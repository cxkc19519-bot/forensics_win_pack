#!/usr/bin/env python3
"""
Cross-platform (Windows + macOS) offline computer forensics pre-extractor.
Supports:
  - Raw / E01 / VMDK / VHDX / VHD / QCOW2 images via dissect.target + pyewf
  - Already-mounted Windows partition directories (e.g. X:\\)
Outputs to --out (typically work/ext/):
  - MANIFEST.txt             (size\tpath index of key partitions/user & app dirs)
  - reg/                     (SYSTEM, SOFTWARE, SAM, SECURITY, *_NTUSER.DAT, *_UsrClass.dat)
  - evtx/                    (key Windows Event Logs)
  - prefetch/                (*.pf Prefetch files)
  - REG_SUMMARY.txt          (via reg_summary.py)
  - EVTX_SUMMARY.txt         (via evtx_summary.py)
  - PRE_EXTRACT_SUMMARY.txt  (OS/host/partitions/top-level & user dir overview)
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY = sys.executable

KEY_EVTX = {
    "Security.evtx",
    "System.evtx",
    "Application.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Windows PowerShell.evtx",
    "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
    "Microsoft-Windows-Windows Defender%4Operational.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
}

SKIP_INDEX_DIRS = {
    "winsxs",
    "driverstore",
    "servicing",
    "assembly",
    "installer",
    "$recycle.bin",
    "system volume information",
    "node_modules",
    ".git",
    "cache",
    "code cache",
    "gpucache",
    "application data",
    "local settings",
    "my documents",
    "nethood",
    "printhood",
    "sendto",
    "templates",
    "cookies",
}

HIGH_VALUE_C_ROOTS = (
    "/c:/Users",
    "/c:/Program Files",
    "/c:/Program Files (x86)",
    "/c:/ProgramData",
    "/c:/Windows/Temp",
    "/c:/Windows/Prefetch",
    "/c:/Windows/Tasks",
    "/c:/Windows/System32/Tasks",
    "/c:/Windows/System32/drivers/etc",
)

SMALL_USER_DOC_EXTS = {".txt", ".md", ".csv", ".ini", ".log", ".key", ".bek", ".rtf", ".pdf", ".docx", ".xlsx", ".png", ".jpg", ".jpeg", ".lnk", ".url"}


def _safe_mkdir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)


def _copy_target_file(src_tp, dst: Path, max_bytes: int = 256 * 1024 * 1024) -> bool:
    try:
        st = src_tp.stat()
        if st.st_size <= 0 or st.st_size > max_bytes:
            return False
        _safe_mkdir(dst.parent)
        with src_tp.open("rb") as rf, dst.open("wb") as wf:
            shutil.copyfileobj(rf, wf, length=1024 * 1024)
        return True
    except Exception:
        return False


def _walk_target_tree(fs, start_path: str, manifest_lines: list[str], max_depth: int = 6, max_entries: int = 80000, deadline: float = float("inf")) -> None:
    stack: list[tuple[str, int]] = [(start_path, 0)]
    while stack and len(manifest_lines) < max_entries and time.monotonic() < deadline:
        cur_s, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            cur_p = fs.path(cur_s)
            entries = list(cur_p.iterdir())
        except Exception:
            continue
        for ent in entries:
            if len(manifest_lines) >= max_entries:
                break
            name = ent.name
            if not name or name in {".", ".."}:
                continue
            low = name.lower()
            full_s = f"{cur_s.rstrip('/')}/{name}"
            try:
                is_dir = ent.is_dir()
            except Exception:
                is_dir = False
            if is_dir and not ent.is_symlink():
                if low in SKIP_INDEX_DIRS:
                    manifest_lines.append(f"0\t{full_s}/ [skipped_deep]")
                    continue
                if depth < max_depth:
                    stack.append((full_s, depth + 1))
            else:
                try:
                    sz = ent.stat().st_size
                except Exception:
                    sz = 0
                manifest_lines.append(f"{sz}\t{full_s}")


def _run_helper_script(script_rel: str, arg_dir: Path, out_txt: Path, timeout: int = 60) -> str:
    sp = ROOT / script_rel
    if not sp.exists() or not arg_dir.exists() or not any(arg_dir.iterdir()):
        return ""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        res = subprocess.run(
            [PY, str(sp), str(arg_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )
        txt = (res.stdout or "") + ("\n[STDERR]\n" + res.stderr if res.stderr and res.returncode != 0 else "")
        out_txt.write_text(txt, encoding="utf-8")
        return f"{out_txt.name} ({len(txt)} chars)"
    except Exception as e:
        return f"{out_txt.name} failed: {e}"


def _index_unlocked_bitlocker(target, docs_dir: Path, out_dir: Path) -> list[str]:
    """Try only explicitly labeled credentials found in extracted evidence; index read-only volumes."""
    candidates: list[tuple[str, str, bool]] = []
    for doc in sorted(docs_dir.rglob("*.txt")):
        try:
            text = doc.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"(?im)^\s*(?:bitlocker|bl)\s*(?:密码|口令|password|passphrase|恢复密钥|recovery(?:\s+key)?)?\s*[:：=]\s*([^\r\n]+)", text):
            value = match.group(1).strip()
            is_recovery = bool(re.fullmatch(r"(?:\d{6}-){7}\d{6}", value))
            if value and len(value) <= 128:
                candidates.append((value, doc.relative_to(docs_dir).as_posix(), is_recovery))
    if not candidates:
        return []
    try:
        import pybde
        from dissect.target.filesystems.ntfs import NtfsFilesystem
    except ImportError:
        return ["BitLocker: pybde/NTFS reader unavailable"]
    notes: list[str] = []
    for volume in target.volumes:
        if getattr(volume, "fs", None) is not None:
            continue
        try:
            volume.seek(0)
            signature = volume.read(32)
            volume.seek(0)
        except Exception:
            continue
        if b"-FVE-FS-" not in signature:
            continue
        for password, source, is_recovery in candidates[:6]:
            unlocked = pybde.volume()
            try:
                if is_recovery:
                    unlocked.set_recovery_password(password)
                else:
                    unlocked.set_password(password)
                volume.seek(0)
                unlocked.open_file_object(volume)
                if unlocked.is_locked():
                    continue
                nfs = NtfsFilesystem(unlocked)
                tag = re.sub(r"[^A-Za-z0-9_.-]", "_", str(volume.name))
                manifest = []
                _walk_target_tree(nfs, "/", manifest, max_depth=7, max_entries=40000)
                manifest_path = out_dir / f"MANIFEST_BITLOCKER_{tag}.txt"
                manifest_path.write_text("\n".join(manifest), encoding="utf-8")
                saved = 0
                total = 0
                for line in manifest:
                    size_s, sep, source_path = line.partition("\t")
                    if not sep or not size_s.isdigit() or source_path.endswith(" [skipped_deep]"):
                        continue
                    size = int(size_s)
                    if Path(source_path).suffix.lower() not in SMALL_USER_DOC_EXTS or not 0 < size <= 8 * 1024 * 1024:
                        continue
                    if total + size > 32 * 1024 * 1024 or saved >= 60:
                        break
                    destination = out_dir / "unlocked_bitlocker" / tag / source_path.lstrip("/")
                    if _copy_target_file(nfs.path(source_path), destination, 8 * 1024 * 1024):
                        saved += 1
                        total += size
                notes.append(f"  - {volume.name}: unlocked using labeled credential from user_docs/{source}; {len(manifest)} indexed entries -> {manifest_path.name}; {saved} bounded document copies -> unlocked_bitlocker/{tag}/")
                break
            except Exception:
                continue
    return notes


def _snapshot_indexed_app_artifacts(fs, manifest_lines: list[str], out_dir: Path) -> list[str]:
    """Copy bounded application evidence that is commonly needed across questions."""
    browser_names = {"history", "login data", "web data", "cookies", "places.sqlite", "cookies.sqlite", "logins.json", "key4.db", "local state", "bookmarks", "preferences", "profiles.ini", "sessionstore.jsonlz4", "recovery.jsonlz4"}
    browser_dirs = {"chrome", "chromium", "edge", "firefox", "floorp", "bravesoftware", "opera software", "vivaldi"}
    copies: list[str] = []
    used = 0
    for line in manifest_lines:
        size_s, sep, source_path = line.partition("\t")
        if not sep or not size_s.isdigit():
            continue
        size = int(size_s)
        if not 0 < size <= 8 * 1024 * 1024 or used + size > 64 * 1024 * 1024:
            continue
        parts = source_path.lower().split("/")
        name = parts[-1]
        browser = name in browser_names and bool(browser_dirs.intersection(parts))
        crypto_config = "appdata" in parts and bool({"veracrypt", "cryptomator"}.intersection(parts)) and Path(name).suffix in {".xml", ".log", ".json", ".txt"}
        database_config = name in {"my.ini", "my.cnf"}
        clipboard = "clipboard" in parts and bool({"pinned", "historydata"}.intersection(parts)) and size <= 1024 * 1024
        if not (browser or crypto_config or database_config or clipboard):
            continue
        relative = Path(*[part.replace(":", "_") for part in source_path.strip("/").split("/")])
        destination = out_dir / "app_artifacts" / relative
        if _copy_target_file(fs.path(source_path), destination, 8 * 1024 * 1024):
            used += size
            copies.append(f"{source_path} -> {destination.relative_to(out_dir).as_posix()} ({size} B)")
    return copies


def _summarize_container_candidates(target, manifest: Path, out_dir: Path) -> str:
    """Record evidence-local high-entropy file candidates without copying the containers."""
    common_dir = ROOT / "scripts" / "common"
    if str(common_dir) not in sys.path:
        sys.path.insert(0, str(common_dir))
    from veracrypt_offline import scan_manifest

    found = scan_manifest(target, manifest, max_files=24)
    if not found:
        return ""
    lines = ["# High-entropy sector-aligned file candidates (identification requires verified volume header)"]
    for item in found:
        lines.append(f"{item['size']}\t{item['path']}\tNTFS inode={item['inode']}\thead entropy={item['head_entropy']:.4f}\ttail entropy={item['tail_entropy']:.4f}")
    destination = out_dir / "CONTAINER_CANDIDATES.txt"
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f"{len(found)} high-entropy sector-aligned candidates -> {destination.name}"


def extract_via_dissect(img: Path, out_dir: Path, multi: bool = False) -> None:
    from dissect.target import Target

    t0 = time.time()
    t = Target.open(str(img))
    summary: list[str] = [
        f"# PRE_EXTRACT_SUMMARY for {img.name}",
        f"Image: {img}",
        f"OS: {getattr(t, 'os', 'unknown')} | Hostname: {getattr(t, 'hostname', 'unknown')}",
        "",
    ]

    fs = t.fs
    root_entries = []
    try:
        root_entries = [x.name for x in fs.path("/").iterdir()]
    except Exception as e:
        summary.append(f"[WARN] failed to list '/': {e}")
    summary.append(f"Root volumes/mounts: {root_entries}")

    manifest_lines: list[str] = []

    # Summarize volumes (including unmounted / BitLocker -FVE-FS- partitions!)
    try:
        vol_lines = []
        for index, v in enumerate(t.volumes):
            hdr = b""
            try:
                old_offset = v.tell()
                try:
                    v.seek(0)
                    hdr = v.read(32)
                finally:
                    v.seek(old_offset)
            except Exception:
                pass
            tag = "BitLocker(-FVE-FS-)" if b"-FVE-FS-" in hdr else (f"fs={getattr(v, 'fs', None)}")
            vol_lines.append(f"  - {v.name} | size={v.size:,} B ({v.size/(1024**3):.2f} GB) | {tag}")
            vfs = v.fs
            if getattr(vfs, "__type__", "") in {"ext", "xfs", "btrfs"} or (multi and vfs is not None):
                per_volume = []
                deadline = time.monotonic() + 18
                for root in ("/home", "/root", "/etc", "/overlay", "/ostree", "/"):
                    _walk_target_tree(vfs, root, per_volume, max_depth=9 if root != "/" else 4,
                                      max_entries=18000, deadline=deadline)
                filename = f"MANIFEST_VOLUME_{index:02d}.txt"
                unique = list(dict.fromkeys(per_volume))
                (out_dir / filename).write_text("\n".join(unique), encoding="utf-8")
                vol_lines.append(f"    {filename}: {len(unique)} entries (bounded, depth 4–9, volume-relative; --volume-index {index})")
        if vol_lines:
            summary.append("## Disk Volumes:\n" + "\n".join(vol_lines))
    except Exception:
        pass

    # 1. Shallow listing of each top-level drive/volume (e.g. /c:/, /e:/, /d:/)
    non_sys_vols = []
    for vol in root_entries:
        v_low = vol.lower()
        if v_low in {"sysvol", "efi", "$recycle.bin"}:
            continue
        v_path = f"/{vol}"
        try:
            top_items = [x.name for x in fs.path(v_path).iterdir() if not x.name.startswith("$")]
            summary.append(f"\n## Volume {v_path} (top {len(top_items)} items)")
            summary.append("  " + ", ".join(top_items[:60]))
        except Exception:
            pass
        if v_low not in {"c:", "c"}:
            non_sys_vols.append(v_path)

    # Index all non-C volumes thoroughly (often hold tools/data/backups!)
    merged_deadline = time.monotonic() + 25 if multi else float("inf")
    for vp in non_sys_vols:
        _walk_target_tree(fs, vp, manifest_lines, max_depth=6, max_entries=80000, deadline=merged_deadline)

    # Index high-value C: directories (/c:/Users needs depth 9 for AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine & Browser profiles)
    for cp in HIGH_VALUE_C_ROOTS:
        try:
            if fs.path(cp).exists():
                depth = 9 if cp == "/c:/Users" else 5
                _walk_target_tree(fs, cp, manifest_lines, max_depth=depth, max_entries=120000)
        except Exception:
            pass

    # Summarize user Desktop / Downloads / Documents and extract small text/key files (<= 1MB)
    docs_dir = out_dir / "user_docs"
    _safe_mkdir(docs_dir)
    docs_copied = []
    try:
        users_p = fs.path("/c:/Users")
        if users_p.exists():
            for u in users_p.iterdir():
                if not u.is_dir() or u.name.lower() in {"all users", "default", "default user", "public"}:
                    continue
                summary.append(f"\n## User: {u.name}")
                for sub in ("Desktop", "Downloads", "Documents"):
                    sp = fs.path(f"/c:/Users/{u.name}/{sub}")
                    try:
                        if sp.exists():
                            entries = list(sp.iterdir())
                            names = [x.name for x in entries if x.name.lower() != "desktop.ini"]
                            summary.append(f"  {sub}: {names[:40]}")
                            for x in entries:
                                if not x.is_dir() and x.suffix.lower() in SMALL_USER_DOC_EXTS:
                                    if _copy_target_file(x, docs_dir / u.name / sub / x.name, max_bytes=8 * 1024 * 1024):
                                        docs_copied.append(f"{u.name}/{sub}/{x.name}")
                    except Exception:
                        pass
                # Also extract PowerShell ConsoleHost_history.txt if present
                ps_hist = fs.path(f"/c:/Users/{u.name}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
                try:
                    if ps_hist.exists() and _copy_target_file(ps_hist, docs_dir / u.name / "ConsoleHost_history.txt", max_bytes=4 * 1024 * 1024):
                        docs_copied.append(f"{u.name}/ConsoleHost_history.txt")
                except Exception:
                    pass
    except Exception:
        pass
    if docs_copied:
        summary.append(f"## Extracted small user docs -> user_docs/: {docs_copied}")
    unlocked_notes = [] if multi else _index_unlocked_bitlocker(t, docs_dir, out_dir)
    if unlocked_notes:
        (out_dir / "BITLOCKER_SUMMARY.txt").write_text("\n".join(unlocked_notes) + "\n", encoding="utf-8")
        summary.append("\n## Read-only unlocked BitLocker volumes:\n" + "\n".join(unlocked_notes))
    app_notes = _snapshot_indexed_app_artifacts(fs, manifest_lines, out_dir)
    if app_notes:
        (out_dir / "ARTIFACT_SUMMARY.txt").write_text("\n".join(app_notes) + "\n", encoding="utf-8")
        summary.append(f"## Application artifact snapshots: {len(app_notes)} copies -> ARTIFACT_SUMMARY.txt")

    # 2. Extract Registry hives -> out_dir/reg/
    reg_dir = out_dir / "reg"
    _safe_mkdir(reg_dir)
    reg_copied = []
    for hive in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY"):
        hp = fs.path(f"/c:/Windows/System32/config/{hive}")
        if _copy_target_file(hp, reg_dir / hive):
            reg_copied.append(hive)
    amc = fs.path("/c:/Windows/AppCompat/Programs/Amcache.hve")
    if _copy_target_file(amc, reg_dir / "Amcache.hve"):
        reg_copied.append("Amcache.hve")
    try:
        for u in fs.path("/c:/Users").iterdir():
            if not u.is_dir() or u.name.lower() in {"all users", "default", "default user", "public"}:
                continue
            ntu = fs.path(f"/c:/Users/{u.name}/NTUSER.DAT")
            if _copy_target_file(ntu, reg_dir / f"{u.name}_NTUSER.DAT"):
                reg_copied.append(f"{u.name}_NTUSER.DAT")
            uc = fs.path(f"/c:/Users/{u.name}/AppData/Local/Microsoft/Windows/UsrClass.dat")
            if _copy_target_file(uc, reg_dir / f"{u.name}_UsrClass.dat"):
                reg_copied.append(f"{u.name}_UsrClass.dat")
    except Exception:
        pass
    summary.append(f"\n## Extracted Registry Hives ({len(reg_copied)}): {reg_copied}")

    # 3. Extract key EVTX logs -> out_dir/evtx/
    evtx_dir = out_dir / "evtx"
    _safe_mkdir(evtx_dir)
    evtx_copied = []
    try:
        log_root = fs.path("/c:/Windows/System32/winevt/Logs")
        if log_root.exists():
            for lf in log_root.iterdir():
                if lf.name in KEY_EVTX or any(term in lf.name.lower() for term in ("powershell", "defender", "bitlocker")):
                    if _copy_target_file(lf, evtx_dir / lf.name, max_bytes=64 * 1024 * 1024):
                        evtx_copied.append(lf.name)
    except Exception:
        pass
    summary.append(f"## Extracted EVTX ({len(evtx_copied)}): {evtx_copied}")

    # 4. Extract Prefetch -> out_dir/prefetch/
    pf_dir = out_dir / "prefetch"
    _safe_mkdir(pf_dir)
    pf_copied = 0
    try:
        pfr = fs.path("/c:/Windows/Prefetch")
        if pfr.exists():
            for pf in pfr.iterdir():
                if pf.name.lower().endswith(".pf"):
                    if _copy_target_file(pf, pf_dir / pf.name, max_bytes=16 * 1024 * 1024):
                        pf_copied += 1
    except Exception:
        pass
    summary.append(f"## Extracted Prefetch: {pf_copied} .pf files")

    # 5. Write MANIFEST.txt
    manifest_p = out_dir / "MANIFEST.txt"
    manifest_p.write_text("\n".join(manifest_lines), encoding="utf-8")
    summary.append(f"## MANIFEST.txt: {len(manifest_lines)} files indexed")
    try:
        container_note = "" if multi else _summarize_container_candidates(t, manifest_p, out_dir)
        if container_note:
            summary.append(f"## Encrypted container triage: {container_note}")
    except Exception as error:
        summary.append(f"## Encrypted container triage unavailable: {type(error).__name__}: {error}")

    # 6. Run reg_summary.py & evtx_summary.py
    reg_note = _run_helper_script("scripts/comp/common/reg_summary.py", reg_dir, out_dir / "REG_SUMMARY.txt", timeout=90)
    evtx_note = _run_helper_script("scripts/comp/common/evtx_summary.py", evtx_dir, out_dir / "EVTX_SUMMARY.txt", timeout=90)
    summary.append(f"## Auto Summaries: reg={reg_note or 'none'}, evtx={evtx_note or 'none'}")
    summary.append(f"## Elapsed: {time.time() - t0:.2f}s")

    (out_dir / "PRE_EXTRACT_SUMMARY.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print(f"[OK] pre-extract done: {len(manifest_lines)} files indexed, reg={len(reg_copied)}, evtx={len(evtx_copied)}, pf={pf_copied} ({time.time() - t0:.1f}s) -> {out_dir}", flush=True)


def extract_mounted_dir(root_dir: Path, out_dir: Path) -> None:
    t0 = time.time()
    manifest_lines: list[str] = []
    for cur_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_INDEX_DIRS]
        for fn in files:
            fp = Path(cur_root) / fn
            try:
                sz = fp.stat().st_size
            except OSError:
                sz = 0
            manifest_lines.append(f"{sz}\t{fp}")
            if len(manifest_lines) >= 80000:
                break
        if len(manifest_lines) >= 80000:
            break

    (out_dir / "MANIFEST.txt").write_text("\n".join(manifest_lines), encoding="utf-8")
    reg_src = root_dir / "Windows/System32/config"
    evtx_src = root_dir / "Windows/System32/winevt/Logs"
    reg_note = _run_helper_script("scripts/comp/common/reg_summary.py", reg_src, out_dir / "REG_SUMMARY.txt", timeout=90)
    evtx_note = _run_helper_script("scripts/comp/common/evtx_summary.py", evtx_src, out_dir / "EVTX_SUMMARY.txt", timeout=90)
    summary = [
        f"# PRE_EXTRACT_SUMMARY for mounted dir {root_dir}",
        f"## MANIFEST.txt: {len(manifest_lines)} files indexed",
        f"## Auto Summaries: reg={reg_note or 'none'}, evtx={evtx_note or 'none'}",
        f"## Elapsed: {time.time() - t0:.2f}s",
    ]
    (out_dir / "PRE_EXTRACT_SUMMARY.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print(f"[OK] pre-extract done (mounted dir): {len(manifest_lines)} files indexed -> {out_dir}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Windows/Computer forensics pre-extractor")
    inputs = ap.add_mutually_exclusive_group()
    inputs.add_argument("--img", default="", help="Path to a disk image or mounted partition directory")
    inputs.add_argument("--imgs", nargs="+", help="Build a source-bound cache for these evidence paths")
    ap.add_argument("--material", default="", help="Optional material tag (for compatibility)")
    ap.add_argument("--out", required=True, help="Output directory (e.g. work/ext)")
    args = ap.parse_args()

    out_dir = Path(args.out).resolve()
    _safe_mkdir(out_dir)
    if args.imgs:
        from pre_extract_set import build

        def extract(src, dest, multi):
            if src.is_dir():
                extract_mounted_dir(src, dest)
            else:
                extract_via_dissect(src, dest, multi)

        build(out_dir, args.imgs, extract)
        return

    if not args.img:
        (out_dir / "PRE_EXTRACT_SUMMARY.txt").write_text("[WARN] --img not provided, skipped.\n", encoding="utf-8")
        print("[WARN] --img not provided, skipped pre-extract", flush=True)
        return

    src = Path(args.img).expanduser()
    if not src.exists():
        (out_dir / "PRE_EXTRACT_SUMMARY.txt").write_text(f"[WARN] evidence path not found: {src}\n", encoding="utf-8")
        print(f"[WARN] evidence path not found: {src}", flush=True)
        return

    if src.is_dir():
        extract_mounted_dir(src, out_dir)
    else:
        try:
            extract_via_dissect(src, out_dir)
        except Exception as e:
            msg = f"[WARN] dissect.target failed on {src}: {e}\n"
            (out_dir / "PRE_EXTRACT_SUMMARY.txt").write_text(msg, encoding="utf-8")
            print(msg.strip(), flush=True)


if __name__ == "__main__":
    main()
