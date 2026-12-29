#!/usr/bin/env python3
"""
Cross-platform (Windows + macOS) Linux/Server forensics pre-extractor via dissect.target.
- Automatically opens nested guest virtual disks (e.g. ESXi VMFS *-flat.vmdk, .vhd/.vhdx/.qcow2)
  in-place without copying multi-GB disk files.
- Indexes business directories (/www, /var/www, /home, /root, /opt, /srv, /etc, /var/log, /var/spool/cron, etc.)
  into MANIFEST_<vm>.txt without letting "/" swallow subdirectories via a shared seen-set.
- Summarizes Docker containers (names/images/mounts), BT Panel / Web sites / MySQL DBs / Backups (+SHA256),
  and snapshots key configs, bash_history, crontabs, and small SQLite DBs to nested_<vm>/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from pathlib import Path

# Business & forensic directories scanned with full depth (DB dirs FIRST so static web files never starve them!)
KEY_DIRS = (
    "/www/server/data",
    "/var/lib/mysql",
    "/www",
    "/var/www",
    "/home",
    "/root",
    "/opt",
    "/srv",
    "/data",
    "/etc",
    "/var/log",
    "/var/spool/cron",
    "/usr/local/etc",
    "/usr/local/nginx",
    "/usr/local/apache",
    "/usr/local/mysql",
)
# Skip noisy OS binary/library trees so business files aren't buried or timed out
SKIP_DIRS = {
    "proc", "sys", "dev", "run", "tmp", ".git", "node_modules", "__pycache__",
    ".cache", "cache", "overlay2", "man", "doc", "locale", "i18n",
    "bin", "sbin", "lib", "lib64", "usr/share", "usr/lib", "usr/lib64", "usr/bin", "usr/sbin",
}
NESTED_DISK_EXTS = (".vmdk", ".vhd", ".vhdx", ".qcow2", ".img", ".raw")
SNAPSHOT_CONFIG_PATHS = (
    "/etc/os-release",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/crontab",
    "/etc/samba/smb.conf",
    "/etc/nginx/nginx.conf",
    "/etc/httpd/conf/httpd.conf",
    "/etc/my.cnf",
    "/etc/docker/daemon.json",
    "/root/.bash_history",
    "/root/anaconda-ks.cfg",
)
MAX_HOST_MANIFEST = 80000
MAX_GUEST_MANIFEST = 40000
MAX_NESTED_DISKS = 6
MIN_NESTED_DISK_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_SNAPSHOT_BYTES = 512 * 1024  # 512 KB
MAX_SQLITE_SNAP_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_BACKUP_HASH_BYTES = 512 * 1024 * 1024  # 512 MB
MAX_GUEST_INDEX_SECONDS = 55.0
DOCKER_MOUNT_SKIP_DIRS = {
    "overlay2", "node_modules", ".git", "__pycache__", ".cache", "cache",
    "metadata", "mediacache", "transcodes", "blobs", "media", "books",
    "audiobooks", "podcasts", "thumbnails", "images", "attachments", "backups",
}


def _safe_tag(name: str) -> str:
    s = re.sub(r"(-flat)?\.(vmdk|vhd|vhdx|qcow2|img|raw)$", "", name, flags=re.I)
    s = re.sub(r"[^A-Za-z0-9_.-]+", "_", s).strip("_")
    return s or "guest"


def _sha256_file_obj(fh, limit_bytes: int = MAX_BACKUP_HASH_BYTES) -> str:
    h = hashlib.sha256()
    read_total = 0
    while True:
        chunk = fh.read(1024 * 1024)
        if not chunk:
            break
        read_total += len(chunk)
        if read_total > limit_bytes:
            return "(skipped:>512MB)"
        h.update(chunk)
    return h.hexdigest()


def _index_fs(
    fs,
    manifest_lines: list[str],
    limit: int,
    max_depth: int = 8,
    budget_s: float = 55.0,
    extra_roots: list[str] | None = None,
) -> bool:
    """
    Index top-level files of '/' (without marking subdirectories as seen!)
    then recursively walk KEY_DIRS (plus any discovered Docker bind-mount dirs)
    with proper depth and noise skipping.
    """
    seen_files: set[str] = set()
    visited_dirs: set[str] = set()
    deadline = time.time() + budget_s
    truncated = False

    # 1. Record top-level files (and .Recycle_bin entries) at "/" without poisoning subdirs
    try:
        for ent in list(fs.path("/").iterdir())[:200]:
            name = ent.name
            if not name or name in {".", ".."}:
                continue
            try:
                is_dir = ent.is_dir()
            except Exception:
                is_dir = False
            full_s = f"/{name}"
            if is_dir:
                manifest_lines.append(f"0\t{full_s}/")
                if name == ".Recycle_bin":
                    try:
                        for re_ent in list(ent.iterdir())[:200]:
                            rsz = 0 if re_ent.is_dir() else (re_ent.stat().st_size if hasattr(re_ent, "stat") else 0)
                            manifest_lines.append(f"{rsz}\t/.Recycle_bin/{re_ent.name}")
                    except Exception:
                        pass
            else:
                try:
                    sz = ent.stat().st_size
                except Exception:
                    sz = 0
                if full_s not in seen_files:
                    seen_files.add(full_s)
                    manifest_lines.append(f"{sz}\t{full_s}")
    except Exception:
        pass

    # 2. Recursively index KEY_DIRS (mark dir visited ONLY when actually popped & expanded)
    for kd in KEY_DIRS:
        if len(manifest_lines) >= limit or time.time() > deadline:
            truncated = True
            break
        try:
            if not fs.path(kd).exists():
                continue
        except Exception:
            continue
        stack = [(kd, 0)]
        while stack and len(manifest_lines) < limit:
            if time.time() > deadline:
                truncated = True
                break
            cur_s, d = stack.pop()
            if cur_s in visited_dirs or d > max_depth:
                continue
            visited_dirs.add(cur_s)
            try:
                entries = list(fs.path(cur_s).iterdir())
            except Exception:
                continue
            for ent in entries:
                name = ent.name
                if not name or name in {".", ".."}:
                    continue
                low_name = name.lower()
                full_s = f"{cur_s.rstrip('/')}/{name}" if cur_s != "/" else f"/{name}"
                rel_no_slash = full_s.lstrip("/")
                if low_name in SKIP_DIRS or rel_no_slash in SKIP_DIRS:
                    continue
                try:
                    is_dir = ent.is_dir()
                except Exception:
                    is_dir = False
                if is_dir:
                    if d < max_depth and full_s not in visited_dirs:
                        stack.append((full_s, d + 1))
                else:
                    if full_s in seen_files:
                        continue
                    seen_files.add(full_s)
                    try:
                        sz = ent.stat().st_size
                    except Exception:
                        sz = 0
                    manifest_lines.append(f"{sz}\t{full_s}")

    # 3. Targeted deep pass on Docker bind-mount directories (e.g. Jellyfin/App config, data, log)
    if extra_roots and len(manifest_lines) < limit:
        extra_deadline = max(deadline, time.time() + 15.0)
        for er in extra_roots:
            if len(manifest_lines) >= limit or time.time() > extra_deadline:
                truncated = True
                break
            try:
                if not fs.path(er).exists():
                    continue
            except Exception:
                continue
            # Allow expanding mounted dirs even if they were hit at max_depth in pass 2
            stack = [(er, 0)]
            extra_visited: set[str] = set()
            while stack and len(manifest_lines) < limit:
                if time.time() > extra_deadline:
                    truncated = True
                    break
                cur_s, d = stack.pop()
                if cur_s in extra_visited or d > 6:
                    continue
                extra_visited.add(cur_s)
                try:
                    entries = list(fs.path(cur_s).iterdir())
                except Exception:
                    continue
                for ent in entries:
                    name = ent.name
                    if not name or name in {".", ".."}:
                        continue
                    low_name = name.lower()
                    full_s = f"{cur_s.rstrip('/')}/{name}" if cur_s != "/" else f"/{name}"
                    if low_name in SKIP_DIRS or low_name in DOCKER_MOUNT_SKIP_DIRS:
                        continue
                    try:
                        is_dir = ent.is_dir()
                    except Exception:
                        is_dir = False
                    if is_dir:
                        if d < 6 and full_s not in extra_visited:
                            stack.append((full_s, d + 1))
                    else:
                        if full_s in seen_files:
                            continue
                        seen_files.add(full_s)
                        try:
                            sz = ent.stat().st_size
                        except Exception:
                            sz = 0
                        manifest_lines.append(f"{sz}\t{full_s}")
    return truncated


def _save_small_file(fs, src_path: str, dst_path: Path, max_bytes: int) -> int:
    tp = fs.path(src_path)
    st = tp.stat()
    if st.st_size <= 0 or st.st_size > max_bytes:
        return 0
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with tp.open("rb") as fh:
        data = fh.read(max_bytes)
    dst_path.write_bytes(data)
    return len(data)


def _snapshot_guest_configs(fs, snap_dir: Path) -> list[str]:
    saved: list[str] = []
    # Fixed key configs
    for cpath in SNAPSHOT_CONFIG_PATHS:
        try:
            dst = snap_dir / cpath.lstrip("/").replace("/", "__")
            n = _save_small_file(fs, cpath, dst, MAX_SNAPSHOT_BYTES)
            if n > 0:
                saved.append(f"{cpath} -> {dst.name} ({n} B)")
        except Exception:
            continue

    # Dynamic: /home/*/.bash_history and /var/spool/cron/*
    for parent_dir, pat, prefix in (
        ("/home", ".bash_history", "home__"),
        ("/var/spool/cron", None, "cron__"),
    ):
        try:
            for ent in list(fs.path(parent_dir).iterdir())[:50]:
                if pat is None:
                    if ent.is_dir():
                        continue
                    sp = f"{parent_dir}/{ent.name}"
                    dst = snap_dir / f"{prefix}{ent.name}"
                else:
                    sp = f"{parent_dir}/{ent.name}/{pat}"
                    dst = snap_dir / f"{prefix}{ent.name}__{pat}"
                try:
                    n = _save_small_file(fs, sp, dst, MAX_SNAPSHOT_BYTES)
                    if n > 0:
                        saved.append(f"{sp} -> {dst.name} ({n} B)")
                except Exception:
                    continue
        except Exception:
            continue

    # Dynamic: BT Panel SQLite DBs & small history/log JSON/BAK files
    bt_db_dir = "/www/server/panel/data"
    bt_hist_names = {"dir_history.json", "file_history_data.json", "logs.bak", "home.json", "node.json"}
    try:
        for ent in list(fs.path(bt_db_dir).iterdir())[:150]:
            if ent.is_dir():
                continue
            low = ent.name.lower()
            is_db = low.endswith((".db", ".sqlite", ".sqlite3"))
            is_hist = low in bt_hist_names or (low.endswith(".bak") and "log" in low)
            if is_db or is_hist:
                sp = f"{bt_db_dir}/{ent.name}"
                dst = snap_dir / f"bt_panel__{ent.name}"
                limit_b = MAX_SQLITE_SNAP_BYTES if is_db else (5 * 1024 * 1024)
                try:
                    n = _save_small_file(fs, sp, dst, limit_b)
                    if n > 0:
                        saved.append(f"{sp} -> {dst.name} ({n} B)")
                except Exception:
                    continue
    except Exception:
        pass
    return saved


def _summarize_docker(fs, snap_dir: Path) -> tuple[list[str], int]:
    """Read /var/lib/docker/containers/*/config.v2.json to list all containers, images, and bind/volume mounts."""
    lines: list[str] = ["# DOCKER_SUMMARY"]
    cnt = 0
    cdir = "/var/lib/docker/containers"
    try:
        cids = list(fs.path(cdir).iterdir())
    except Exception:
        return [], 0
    for c in cids[:100]:
        if not c.is_dir():
            continue
        cid = c.name
        cfg_path = f"{cdir}/{cid}/config.v2.json"
        try:
            with fs.path(cfg_path).open("rb") as fh:
                cfg = json.loads(fh.read(2 * 1024 * 1024))
            name = cfg.get("Name", "?")
            img = (cfg.get("Config") or {}).get("Image", "?")
            state = cfg.get("State") or {}
            running = state.get("Running", False)
            mounts = []
            mp = cfg.get("MountPoints") or {}
            if isinstance(mp, dict):
                for dst_m, info in mp.items():
                    if isinstance(info, dict):
                        src_m = info.get("Source") or info.get("Name") or "?"
                        mounts.append(f"{src_m} -> {dst_m}")
            lines.append(f"- `{cid[:12]}` **{name}** | image=`{img}` | running={running}")
            for m in mounts[:12]:
                lines.append(f"    mount: {m}")
            cnt += 1
        except Exception as e:
            lines.append(f"- `{cid[:12]}` (config read error: {e})")
    if cnt > 0:
        snap_dir.mkdir(parents=True, exist_ok=True)
        (snap_dir / "DOCKER_SUMMARY.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines, cnt


def _summarize_bt_and_web(fs, snap_dir: Path) -> tuple[list[str], bool]:
    """Summarize BT Panel websites (/www/wwwroot), MySQL DBs (/www/server/data), and backups (/www/backup + SHA256)."""
    lines: list[str] = ["# BT_WEB_SUMMARY"]
    has_any = False

    # Websites
    for wroot in ("/www/wwwroot", "/var/www"):
        try:
            sites = sorted(ent.name for ent in fs.path(wroot).iterdir())
            if sites:
                has_any = True
                lines.append(f"## Websites in `{wroot}` ({len(sites)}):")
                for s in sites[:80]:
                    lines.append(f"  - {wroot}/{s}")
        except Exception:
            pass

    # Docker apps (BT dk_project)
    for droot in ("/www/dk_project/dk_app", "/opt"):
        try:
            apps = sorted(ent.name for ent in fs.path(droot).iterdir())
            if apps:
                has_any = True
                lines.append(f"## Apps in `{droot}` ({len(apps)}):")
                for a in apps[:80]:
                    lines.append(f"  - {droot}/{a}")
        except Exception:
            pass

    # MySQL data dirs
    for mroot in ("/www/server/data", "/var/lib/mysql"):
        try:
            items = list(fs.path(mroot).iterdir())
            if items:
                has_any = True
                lines.append(f"## MySQL Data in `{mroot}`:")
                for ent in sorted(items, key=lambda x: x.name)[:100]:
                    if ent.is_dir():
                        try:
                            tbls = [t.name for t in list(ent.iterdir()) if t.name.endswith(".frm")]
                            lines.append(f"  - [DB] {mroot}/{ent.name} ({len(tbls)} .frm tables)")
                        except Exception:
                            lines.append(f"  - [DB] {mroot}/{ent.name}")
                    else:
                        if ent.name.startswith("mysql-bin") or ent.name.endswith((".log", ".err")):
                            sz = ent.stat().st_size if hasattr(ent, "stat") else 0
                            lines.append(f"  - {ent.name} ({sz:,} B)")
        except Exception:
            pass

    # Backups (with SHA256 for archives <= 512MB)
    broot = "/www/backup"
    try:
        bitems = list(fs.path(broot).iterdir())
        if bitems:
            has_any = True
            lines.append(f"## Backups in `{broot}`:")
            stack = [(broot, 0)]
            bcnt = 0
            while stack and bcnt < 80:
                cur, d = stack.pop(0)
                if d > 3:
                    continue
                try:
                    entries = list(fs.path(cur).iterdir())
                except Exception:
                    continue
                for ent in sorted(entries, key=lambda x: x.name):
                    fp = f"{cur.rstrip('/')}/{ent.name}"
                    try:
                        if ent.is_dir():
                            if d < 3:
                                stack.append((fp, d + 1))
                        else:
                            sz = ent.stat().st_size
                            extra = ""
                            if sz <= MAX_BACKUP_HASH_BYTES and ent.name.lower().endswith((".tar.gz", ".tgz", ".zip", ".7z", ".sql", ".gz", ".tar")):
                                try:
                                    with ent.open("rb") as fh:
                                        extra = f" | sha256={_sha256_file_obj(fh)}"
                                except Exception:
                                    pass
                            lines.append(f"  - {fp} ({sz:,} B){extra}")
                            bcnt += 1
                    except Exception:
                        continue
    except Exception:
        pass

    if has_any:
        snap_dir.mkdir(parents=True, exist_ok=True)
        (snap_dir / "BT_WEB_SUMMARY.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines, has_any


def _extract_docker_mount_sources(docker_lines: list[str]) -> list[str]:
    """Return deduplicated host bind-mount directories worth deep-indexing (configs/data/logs)."""
    out: list[str] = []
    seen: set[str] = set()
    skip_exact = {"/", "/etc/localtime", "/etc/timezone", "/var/run/docker.sock", "/www/wwwroot"}
    for ln in docker_lines:
        s = ln.strip()
        if not s.startswith("mount:"):
            continue
        src = s[len("mount:") :].split("->", 1)[0].strip()
        if not src.startswith("/") or src in skip_exact or src in seen:
            continue
        # Skip massive pure-media or binary-only mounts
        low = src.lower()
        if any(low.endswith("/" + k) for k in ("media", "books", "audiobooks", "podcasts", "cache", "metadata", "mysql-files")):
            continue
        if any(low.endswith(ext) for ext in (".sock", ".cnf", ".yml", ".yaml", ".conf", ".json", ".xml")):
            continue
        seen.add(src)
        out.append(src)
    return out[:60]


def _open_nested_guest(Target, vol_name: str, vfs, rel_path: str, sz: int, out_dir: Path, summary: list[str]) -> bool:
    tag = _safe_tag(Path(rel_path).name)
    t_g = time.time()
    print(f"[*] Opening nested guest '{tag}' ({rel_path}, {sz/(1024**3):.1f} GB) in-place...", flush=True)
    try:
        tp = vfs.path(rel_path)
        fh = tp.open("rb")
        nt = Target()
        nt.disks.add(fh)
        nt.apply()
    except Exception as e:
        summary.append(f"  - [WARN] failed to open nested disk [vol:{vol_name}]{rel_path} ({sz/(1024**3):.2f} GB): {e}")
        return False

    guest_os = getattr(nt, "os", "?")
    guest_host = getattr(nt, "hostname", "?")
    g_vols = []
    for nv in getattr(nt, "volumes", []):
        g_vols.append(f"    * {nv.name} | {nv.size:,} B ({nv.size/(1024**3):.2f} GB) | fs={getattr(nv, 'fs', None)}")

    snap_dir = out_dir / f"nested_{tag}"
    # Summarize Docker FIRST so bind-mount roots get deep-indexed in MANIFEST_<tag>.txt
    docker_lines, docker_cnt = _summarize_docker(nt.fs, snap_dir)
    docker_roots = _extract_docker_mount_sources(docker_lines)

    g_manifest: list[str] = []
    trunc = False
    try:
        trunc = _index_fs(
            nt.fs,
            g_manifest,
            MAX_GUEST_MANIFEST,
            max_depth=8,
            budget_s=MAX_GUEST_INDEX_SECONDS,
            extra_roots=docker_roots,
        )
    except Exception as e:
        summary.append(f"  - [WARN] nested guest {tag} fs index error: {e}")

    manifest_file = out_dir / f"MANIFEST_{tag}.txt"
    manifest_file.write_text("\n".join(g_manifest), encoding="utf-8")

    snap_saved: list[str] = []
    try:
        snap_saved = _snapshot_guest_configs(nt.fs, snap_dir)
    except Exception:
        pass

    _, has_bt = _summarize_bt_and_web(nt.fs, snap_dir)

    note_trunc = " (time/size capped)" if trunc else ""
    summary.append(f"  - **Guest `{tag}`** (from `[vol:{vol_name}]{rel_path}`, {sz/(1024**3):.2f} GB): OS={guest_os} Host={guest_host} ({time.time()-t_g:.1f}s)")
    if g_vols:
        summary.append("\n".join(g_vols))
    extra_note = f", incl. {len(docker_roots)} docker mount(s)" if docker_roots else ""
    summary.append(f"    * Manifest: `{manifest_file.name}` ({len(g_manifest)} entries{note_trunc}{extra_note})")
    if docker_cnt:
        summary.append(f"    * Docker: `{snap_dir.name}/DOCKER_SUMMARY.txt` ({docker_cnt} containers)")
        for dl in docker_lines[1:16]:
            if dl.startswith("- "):
                summary.append(f"      {dl}")
    if has_bt:
        summary.append(f"    * Web/BT/MySQL/Backup summary: `{snap_dir.name}/BT_WEB_SUMMARY.txt`")
    if snap_saved:
        summary.append(f"    * Config/DB snapshots in `{snap_dir.name}/`: " + ", ".join(s.split(" -> ")[1] for s in snap_saved[:15]))
    summary.append(
        f"    * In-place access snippet: `nt = Target(); nt.disks.add(vol_fs.path('{rel_path}').open('rb')); nt.apply()` (DO NOT copy multi-GB vmdk to work/!)"
    )
    print(f"[OK] nested guest '{tag}': {len(g_manifest)} entries, {docker_cnt} containers, {len(snap_saved)} snapshots ({time.time()-t_g:.1f}s)", flush=True)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline Linux/Server image pre-extractor")
    ap.add_argument("--imgs", nargs="+", required=True, help="One or more server disk images or mounted roots")
    ap.add_argument("--out", required=True, help="Output directory (e.g. work/ext)")
    args = ap.parse_args()

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    summary: list[str] = ["# LINUX_SUMMARY"]
    manifest_lines: list[str] = []

    try:
        from dissect.target import Target
    except ImportError:
        Target = None  # type: ignore

    for img_s in args.imgs:
        p = Path(img_s).expanduser()
        if not p.exists():
            summary.append(f"[WARN] missing: {p}")
            continue
        if p.is_dir():
            import os
            for r, dirs, fs in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fn in fs:
                    fp = Path(r) / fn
                    try:
                        sz = fp.stat().st_size
                    except OSError:
                        sz = 0
                    manifest_lines.append(f"{sz}\t{fp}")
                    if len(manifest_lines) >= MAX_HOST_MANIFEST:
                        break
                if len(manifest_lines) >= MAX_HOST_MANIFEST:
                    break
            summary.append(f"[OK] indexed mounted dir {p}: {len(manifest_lines)} entries")
            continue

        if Target is None:
            summary.append(f"[WARN] dissect.target not installed; cannot open {p}")
            continue

        try:
            t = Target.open(str(p))
            summary.append(f"## {p.name}: OS={getattr(t, 'os', '?')} Host={getattr(t, 'hostname', '?')}")
            vol_lines = []
            nested_candidates: list[tuple[str, object, str, int]] = []
            for v in getattr(t, "volumes", []):
                vfs = getattr(v, "fs", None)
                vol_lines.append(f"  - {v.name} | {v.size:,} B ({v.size/(1024**3):.2f} GB) | fs={vfs}")
                vfs_s = (str(getattr(vfs, "__type__", "") or getattr(vfs, "type", "") or vfs)).lower()
                if vfs is not None and any(ft in vfs_s for ft in ("vmfs", "fat", "ext", "xfs", "ntfs", "btrfs", "apfs", "hfs")):
                    try:
                        vroot = vfs.path("/")
                        top_entries = list(vroot.iterdir())
                        for te in top_entries[:200]:
                            if te.name.startswith("."):
                                continue
                            tpath = f"[vol:{v.name}]/{te.name}"
                            if te.is_dir():
                                manifest_lines.append(f"0\t{tpath}/")
                                if te.name.lower() in SKIP_DIRS or te.name.lower() in ("locker", "store", "vmkdump", "core"):
                                    continue
                                try:
                                    sub_entries = list(te.iterdir())[:100]
                                    sub_names = {se.name.lower() for se in sub_entries}
                                    for se in sub_entries:
                                        is_sdir = se.is_dir()
                                        ssz = 0 if is_sdir else (se.stat().st_size if hasattr(se, "stat") else 0)
                                        manifest_lines.append(f"{ssz}\t{tpath}/{se.name}")
                                        if not is_sdir and ssz >= MIN_NESTED_DISK_BYTES:
                                            low = se.name.lower()
                                            if low.endswith("-flat.vmdk"):
                                                nested_candidates.append((v.name, vfs, f"/{te.name}/{se.name}", ssz))
                                            elif low.endswith(NESTED_DISK_EXTS) and "swap" not in low:
                                                if low.endswith(".vmdk") and (low[:-5] + "-flat.vmdk") in sub_names:
                                                    continue
                                                nested_candidates.append((v.name, vfs, f"/{te.name}/{se.name}", ssz))
                                except Exception:
                                    pass
                            else:
                                ssz = te.stat().st_size if hasattr(te, "stat") else 0
                                manifest_lines.append(f"{ssz}\t{tpath}")
                                if ssz >= MIN_NESTED_DISK_BYTES:
                                    low = te.name.lower()
                                    if low.endswith("-flat.vmdk") or (low.endswith(NESTED_DISK_EXTS) and "swap" not in low):
                                        nested_candidates.append((v.name, vfs, f"/{te.name}", ssz))
                    except Exception:
                        pass
            if vol_lines:
                summary.append("### Volumes:\n" + "\n".join(vol_lines))

            if nested_candidates:
                summary.append(f"### Nested Guest Virtual Disks ({len(nested_candidates)} discovered, expanding up to {MAX_NESTED_DISKS} in-place):")
                seen_rel: set[tuple[str, str]] = set()
                opened_cnt = 0
                for vname, vfs, rpath, ssz in nested_candidates:
                    if opened_cnt >= MAX_NESTED_DISKS:
                        break
                    if (vname, rpath) in seen_rel:
                        continue
                    seen_rel.add((vname, rpath))
                    if _open_nested_guest(Target, vname, vfs, rpath, ssz, out_dir, summary):
                        opened_cnt += 1
            else:
                # Non-nested standalone Linux server: also summarize Docker/BT/Web directly
                snap_dir = out_dir / "nested_host"
                _snapshot_guest_configs(t.fs, snap_dir)
                _summarize_docker(t.fs, snap_dir)
                _summarize_bt_and_web(t.fs, snap_dir)

            _index_fs(t.fs, manifest_lines, MAX_HOST_MANIFEST, max_depth=4, budget_s=30.0)
        except Exception as e:
            summary.append(f"[WARN] dissect.target could not auto-open {p.name} (e.g. ESXi VMFS/LVM): {e}")

    (out_dir / "MANIFEST.txt").write_text("\n".join(manifest_lines), encoding="utf-8")
    summary.append(f"## MANIFEST.txt: {len(manifest_lines)} entries ({time.time() - t0:.1f}s)")
    (out_dir / "LINUX_SUMMARY.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print(f"[OK] linux pre-extract done: {len(manifest_lines)} entries -> {out_dir}", flush=True)


if __name__ == "__main__":
    main()
