#!/usr/bin/env python3
"""
Cross-platform (Windows + macOS) offline mobile forensics pre-extractor.
Features:
  - Extracts .tar/.tgz/.tar.gz via Python tarfile (UTF-8, prevents Windows tar.exe GBK mojibake!)
  - Extracts .zip/.npbk/.ldbk via zipfile, or .7z/.rar via 7z/bsdtar
  - Reuses existing non-empty work/ext/phone_fs/ unless --force is passed
  - Generates:
      * MANIFEST.txt       (size\tpath index)
      * MOBILE_SUMMARY.txt (3rd-party packages, real SQLite DBs vs empty decoys, MMKV, archives, user files, system files)
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path
try:
    from .mobile_http_capture import capture_summary, is_capture
    from .json_artifact_scan import load_json
except ImportError:
    from mobile_http_capture import capture_summary, is_capture
    from json_artifact_scan import load_json

SKIP_MEDIA_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".mp4", ".mp3", ".wav", ".ogg", ".so", ".oat", ".vdex", ".art", ".odex"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".tgz", ".gz"}
DB_EXTS = {".db", ".sqlite", ".sqlite3", ".db3"}


def _find_7z() -> str:
    for cand in ("7z", "7zz", "7za", r"C:\Program Files\7-Zip\7z.exe", "/opt/homebrew/bin/7z"):
        hit = shutil.which(cand) or (cand if Path(cand).exists() else "")
        if hit:
            return hit
    return ""


def _safe_extract_tar(src: Path, dst: Path) -> None:
    dst_res = dst.resolve()
    with tarfile.open(src, mode="r:*", encoding="utf-8", errors="replace") as tf:
        for member in tf.getmembers():
            # Prevent path traversal and skip device/FIFO entries
            if member.isdev() or member.isfifo():
                continue
            name = member.name.lstrip("/\\")
            if not name or ".." in Path(name).parts:
                continue
            target = (dst_res / name).resolve()
            if not str(target).startswith(str(dst_res)):
                continue
            try:
                if member.issym() or member.islnk():
                    continue
                tf.extract(member, path=dst_res)
            except Exception:
                continue


def _extract_input(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    suf = src.suffix.lower()
    if suf in {".tar", ".tgz", ".gz"}:
        if os.name == "nt":
            _safe_extract_tar(src, dst)
        else:
            subprocess.run(["tar", "-xf", str(src), "-C", str(dst)], check=False)
    elif suf in {".zip", ".npbk", ".ldbk"}:
        try:
            with zipfile.ZipFile(src) as zf:
                zf.extractall(dst)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError):
            zbin = _find_7z()
            if not zbin:
                raise
            subprocess.run([zbin, "x", "-y", f"-o{dst}", str(src)], check=True)
    else:
        zbin = _find_7z()
        if zbin:
            subprocess.run([zbin, "x", "-y", f"-o{dst}", str(src)], check=False)


def build_summary(target: Path, out_dir: Path, src_label: str, elapsed_s: float) -> None:
    manifest_lines: list[str] = []
    packages: set[str] = set()
    dbs: list[tuple[int, str]] = []
    mmkvs: list[tuple[int, str]] = []
    archives: list[tuple[int, str]] = []
    user_files: list[tuple[int, str]] = []
    sys_files: list[str] = []
    has_enmicromsg = False
    wechat_present = False
    openim_dbs: list[str] = []
    captures = []
    installed_packages = set()
    historical_packages = set()
    json_candidates = []

    key_sys_re = re.compile(r"(packages\.xml|packages\.list|WifiConfigStore\.xml|usagestats[/\\]0[/\\]daily[/\\]|contacts2\.db|mmssms\.db|calllog\.db)", re.I)

    for root, _, files in os.walk(target):
        rp = Path(root)
        r_low = str(rp).replace("\\", "/").lower()

        # Detect package names under /app/ or /data/
        m_data = re.search(r"/data/([a-zA-Z0-9_]+\.[a-zA-Z0-9_.]+)(?:/|$)", r_low)
        if m_data:
            pkg = m_data.group(1)
            packages.add(pkg)
            if pkg == "com.tencent.mm":
                wechat_present = True
        m_app = re.search(r"/app/([a-zA-Z0-9_]+\.[a-zA-Z0-9_.]+)-", r_low)
        if m_app:
            packages.add(m_app.group(1))

        for fn in files:
            fp = rp / fn
            try:
                sz = fp.stat().st_size
            except OSError:
                sz = 0
            manifest_lines.append(f"{sz}\t{fp}")

            fn_low = fn.lower()
            ext = fp.suffix.lower()
            fp_norm = str(fp).replace("\\", "/")

            if "enmicromsg" in fn_low:
                has_enmicromsg = True
            if "openim" in fn_low and ext in DB_EXTS and sz > 4096:
                openim_dbs.append(f"{sz:,} B | {fp}")

            if key_sys_re.search(fp_norm):
                sys_files.append(f"{sz:,} B | {fp}")

            if fn_low == "packages.list" and rp.name == "system":
                try:
                    installed_packages.update(line.split()[0] for line in fp.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
                except OSError:
                    pass

            if sz >= 512 and (ext in DB_EXTS or "/databases" in r_low or not ext) and ext not in SKIP_MEDIA_EXTS:
                try:
                    with fp.open("rb") as fh:
                        sqlite_magic = fh.read(16) == b"SQLite format 3\x00"
                    if sqlite_magic:
                        dbs.append((sz, str(fp)))
                        with sqlite3.connect(fp.resolve().as_uri() + "?immutable=1", uri=True) as conn:
                            capture = is_capture(conn)
                        conn.close()
                        if capture:
                            stats = capture_summary(fp)
                            captures.append((fp, stats))
                            historical_packages.update(r['APP'] for r in stats if r['APP'])
                except (OSError, sqlite3.Error):
                    pass

            if "/mmkv/" in r_low and not fn_low.endswith(".crc") and sz > 0:
                mmkvs.append((sz, str(fp)))

            if 64 <= sz <= 8 * 1024 * 1024 and not ext and "/cache/" in r_low:
                json_candidates.append((sz, fp))

            if ext in ARCHIVE_EXTS and sz > 100 and "/cache/temp/" not in r_low and "/offlinepackage/" not in r_low and "/offlinex/" not in r_low:
                if any(k in r_low for k in ("download", "file_picker", "documents", "tencent", "diange", "openim", "backup", "media/0")):
                    archives.append((sz, str(fp)))

            if ext not in SKIP_MEDIA_EXTS and sz > 0 and any(k in r_low for k in ("/download", "/file_picker", "/documents", "/wxfile")):
                user_files.append((sz, str(fp)))

    (out_dir / "MANIFEST.txt").write_text("\n".join(manifest_lines), encoding="utf-8")

    json_lines = []
    for sz, fp in sorted(json_candidates, key=lambda item: -item[0]):
        try:
            value = load_json(fp, 8 * 1024 * 1024)
        except OSError:
            continue
        if isinstance(value, dict):
            root_keys = ','.join(list(value)[:30])
            json_lines.append(f"{sz}\t{fp}\troot keys: {root_keys}")
        elif isinstance(value, list):
            json_lines.append(f"{sz}\t{fp}\troot array: {len(value)} entries")
    (out_dir / "JSON_CACHE_INDEX.txt").write_text("\n".join(json_lines), encoding="utf-8")

    # Prioritize interesting DBs first
    dbs.sort(key=lambda x: (
        0 if any(k in x[1].lower() for k in ("openim", "enmicromsg", "contacts2", "mmssms", "calllog", "zhulang", "shuqi", "beiwanglu", "aweme", "ucmobile")) else 1,
        -x[0],
    ))
    mmkvs.sort(key=lambda x: -x[0])
    archives.sort(key=lambda x: -x[0])
    user_files.sort(key=lambda x: -x[0])

    # Separate 3rd-party packages from com.android.* / com.google.*
    third_party = sorted(p for p in packages if not p.startswith(("com.android.", "com.google.", "android.")))

    lines: list[str] = [
        f"# MOBILE_SUMMARY for {src_label}",
        "Schema version: 3",
        f"Indexed files: {len(manifest_lines)} | Target root: {target}",
        f"Elapsed: {elapsed_s:.1f}s",
        "",
        "## Key Diagnostic Hints",
    ]
    if wechat_present and not has_enmicromsg:
        lines.append("- [NOTE] com.tencent.mm exists, BUT **NO EnMicroMsg.db** found -> do NOT waste time expecting WeChat chat history there!")
    if openim_dbs:
        lines.append(f"- [HIGH-VALUE] Found OpenIM chat database(s) ({len(openim_dbs)}):")
        for item in openim_dbs[:10]:
            lines.append(f"    {item}")

    lines.append(f"\n## Third-Party Packages ({len(third_party)})")
    lines.append("  " + ", ".join(third_party[:80]))

    if captures:
        lines.append("\n## HTTP capture databases (SQLite schema verified; WAL included)")
        for path, stats in captures:
            lines.append(f"  {path} | records={sum(r['records'] for r in stats)}")
            for entry in stats:
                hosts = ', '.join(entry.get('hosts', []))
                lines.append(f"    {entry['APP']} | {entry['records']} records | first={entry['first_time']} last={entry['last_time']} | hosts: {hosts}")
        lines.append("  Use mobile_http_capture.py for URL and request/response body queries. Traffic proves historical activity, not an uninstall event.")
    if installed_packages and historical_packages:
        lines.append("\n## Historical traffic packages absent from packages.list (verify uninstall via other artifacts)")
        lines.extend(f"  {pkg}" for pkg in sorted(historical_packages - installed_packages))
    if json_lines:
        lines.append(f"\n## Extensionless JSON cache ({len(json_lines)} files)\n  See JSON_CACHE_INDEX.txt for paths and root keys; use json_artifact_scan.py for record-level queries.")

    lines.append(f"\n## Key System Files ({len(sys_files)})")
    for s in sys_files[:35]:
        lines.append(f"  {s}")

    lines.append(f"\n## Key SQLite Databases (top {min(50, len(dbs))} of {len(dbs)})")
    for sz, p in dbs[:50]:
        lines.append(f"  {sz:>10,} B | {p}")

    if mmkvs:
        lines.append(f"\n## MMKV Stores (top {min(30, len(mmkvs))} of {len(mmkvs)})")
        for sz, p in mmkvs[:30]:
            lines.append(f"  {sz:>10,} B | {p}")

    if archives:
        lines.append(f"\n## User / Chat Archives (.zip/.rar/.7z, top {min(30, len(archives))} of {len(archives)})")
        for sz, p in archives[:30]:
            lines.append(f"  {sz:>10,} B | {p}")

    if user_files:
        lines.append(f"\n## Download / file_picker / Documents Files (top {min(40, len(user_files))} of {len(user_files)})")
        for sz, p in user_files[:40]:
            lines.append(f"  {sz:>10,} B | {p}")

    (out_dir / "MOBILE_SUMMARY.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] mobile pre-extract done: {len(manifest_lines)} files indexed, {len(third_party)} 3rd-party pkgs, {len(dbs)} dbs, {len(archives)} archives ({elapsed_s:.1f}s) -> {out_dir}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Cross-platform mobile forensics pre-extractor")
    ap.add_argument("--img", required=True, help="Path to mobile archive (.tar/.zip/.npbk/.ldbk) or extracted directory")
    ap.add_argument("--out", required=True, help="Output directory (e.g. work/ext)")
    ap.add_argument("--force", action="store_true", help="Force re-extraction even if phone_fs already exists")
    args = ap.parse_args()

    t0 = time.time()
    src = Path(args.img).expanduser()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not src.exists():
        msg = f"[WARN] mobile evidence path not found: {src}\n"
        (out_dir / "MOBILE_SUMMARY.txt").write_text(msg, encoding="utf-8")
        print(msg.strip(), flush=True)
        return

    if src.is_dir():
        target = src
    else:
        dst = out_dir / "phone_fs"
        # Preserve deep iOS backup paths on Windows.
        if os.name=="nt" and dst.drive.endswith(":"):
            dst=Path("\\\\?\\" + str(dst))
        if args.force or not dst.exists() or not any(dst.iterdir()):
            _extract_input(src, dst)
        target = dst

    build_summary(target, out_dir, src.name, time.time() - t0)


if __name__ == "__main__":
    main()
