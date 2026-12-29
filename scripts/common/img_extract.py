#!/usr/bin/env python3
"""
Generic read-only disk image & nested VM virtual disk (ESXi VMFS *-flat.vmdk, .vhd/.vhdx/.qcow2)
listing & batch extraction CLI via dissect.target.
Mounts the image/nested guest ONCE per invocation, safely skips volumes where v.fs is None,
and extracts requested files or small directories to --out without copying multi-GB VMDKs.

Examples:
  python img_extract.py --img evidence.E01 --guest guest-name --ls /var/lib
  python img_extract.py --img evidence.E01 --guest guest-name --extract /data/app.db --out work/
  python img_extract.py --img evidence.E01 --guest guest-name --manifest MANIFEST_guest-name.txt --find-text "external client"
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
import hashlib
from pathlib import Path
import re
from types import SimpleNamespace
from uuid import uuid4

if __package__:
    from .evidence_receipt import write_receipt
else:
    from evidence_receipt import write_receipt

NESTED_DISK_EXTS = ("-flat.vmdk", ".vhd", ".vhdx", ".qcow2", ".vmdk")
MIN_NESTED_BYTES = 100 * 1024 * 1024


def _open_target(img_path: Path, guest: str = ""):
    from dissect.target import Target

    t = Target.open(str(img_path))
    if not guest:
        return t

    want = guest.lower().strip()
    candidates: list[tuple[str, object, str, int]] = []
    for v in getattr(t, "volumes", []):
        vfs = getattr(v, "fs", None)
        if vfs is None:
            continue
        vfs_s = (str(getattr(vfs, "__type__", "") or getattr(vfs, "type", "") or vfs)).lower()
        if not any(ft in vfs_s for ft in ("vmfs", "fat", "ext", "xfs", "ntfs", "btrfs", "apfs")):
            continue
        try:
            for te in vfs.path("/").iterdir():
                if te.name.startswith("."):
                    continue
                if te.is_dir():
                    try:
                        for se in te.iterdir():
                            if se.is_dir():
                                continue
                            low = se.name.lower()
                            if any(low.endswith(ext) for ext in NESTED_DISK_EXTS):
                                sz = se.stat().st_size if hasattr(se, "stat") else 0
                                if sz >= MIN_NESTED_BYTES:
                                    candidates.append((v.name, vfs, f"/{te.name}/{se.name}", sz))
                    except Exception:
                        continue
                else:
                    low = te.name.lower()
                    if any(low.endswith(ext) for ext in NESTED_DISK_EXTS):
                        sz = te.stat().st_size if hasattr(te, "stat") else 0
                        if sz >= MIN_NESTED_BYTES:
                            candidates.append((v.name, vfs, f"/{te.name}", sz))
        except Exception:
            continue

    # Prefer -flat.vmdk and exact directory/stem match
    candidates.sort(key=lambda x: (0 if want in x[2].lower() else 1, 0 if x[2].lower().endswith("-flat.vmdk") else 1, -x[3]))
    picked = [c for c in candidates if want in c[2].lower()]
    if not picked:
        avail = [c[2] for c in candidates]
        raise SystemExit(f"[ERR] Nested guest matching {guest!r} not found. Available: {avail}")

    vname, vfs, rel_path, sz = picked[0]
    print(f"[*] Mounting nested guest {rel_path} (from vol={vname}, {sz/(1024**3):.1f} GB)...", flush=True)
    fh = vfs.path(rel_path).open("rb")
    nt = Target()
    nt.disks.add(fh)
    nt.apply()
    return nt


def _resolve_on_target(t, path_s: str):
    """Try target.fs first, then fall back to each volume with non-None fs."""
    try:
        tp = t.fs.path(path_s)
        if tp.exists():
            return tp
    except Exception:
        pass
    for v in getattr(t, "volumes", []):
        vfs = getattr(v, "fs", None)
        if vfs is None:
            continue
        try:
            tp = vfs.path(path_s)
            if tp.exists():
                return tp
        except Exception:
            continue
    return None


def _unlock_bitlocker(target, volume_name, credential_file):
    import pybde
    from dissect.target.filesystems.ntfs import NtfsFilesystem

    choices = [v for v in target.volumes if str(v.name) == volume_name]
    if len(choices) != 1:
        raise ValueError('BitLocker volume identifier is missing or ambiguous')
    if credential_file.stat().st_size > 4096:
        raise ValueError('credential file exceeds limit')
    lines = [line.strip() for line in credential_file.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError('provide one known BitLocker credential per invocation')
    credential = re.sub(r'(?i)^(?:bitlocker|bl)\s*(?:密码|口令|password|恢复密钥|recovery key)?\s*[:：=]\s*', '', lines[0])
    volume = choices[0]
    volume.seek(0)
    if b'-FVE-FS-' not in volume.read(32):
        raise ValueError('selected volume lacks a BitLocker header')
    volume.seek(0)
    unlocked = pybde.volume()
    if re.fullmatch(r'(?:\d{6}-){7}\d{6}', credential):
        unlocked.set_recovery_password(credential)
    else:
        unlocked.set_password(credential)
    unlocked.open_file_object(volume)
    if unlocked.is_locked():
        raise ValueError('provided BitLocker credential did not unlock the selected volume')
    return SimpleNamespace(fs=NtfsFilesystem(unlocked), volumes=[])


def _copy_file(tp, dst: Path, max_bytes: int) -> tuple[bool, int, str, str]:
    created = False
    copied = 0
    try:
        sz = tp.stat().st_size if hasattr(tp, "stat") else 0
        if sz > max_bytes:
            return False, sz, f"SKIP(>max {max_bytes/(1024**2):.0f}MB)", ""
        dst.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with tp.open("rb") as src_f, dst.open("xb") as out_f:
            created = True
            while chunk := src_f.read(1024 * 1024):
                if copied + len(chunk) > max_bytes:
                    raise ValueError("source exceeded configured copy limit")
                out_f.write(chunk)
                digest.update(chunk)
                copied += len(chunk)
        if copied != sz:
            raise ValueError(f"short or changed source: expected {sz}, copied {copied}")
        return True, copied, "OK", digest.hexdigest()
    except Exception as e:
        if created:
            dst.unlink(missing_ok=True)
        return False, copied, f"ERR:{e}", ""


def _output_path(source):
    parts = source.replace('\\', '/').strip('/').split('/')
    if not parts or any(part in ('', '.', '..') for part in parts):
        raise ValueError(f'unsafe source path: {source}')
    if len(parts[0]) == 2 and parts[0][1] == ':' and parts[0][0].isascii() and parts[0][0].isalpha():
        parts[0] = parts[0][0] + '_'
    if any(':' in part or '\x00' in part for part in parts):
        raise ValueError(f'unsafe source path: {source}')
    return Path(*parts)


def _plan_extractions(target, sources, max_files, max_depth):
    plan, issues, seen = [], [], set()
    for source in dict.fromkeys(sources):
        obj = _resolve_on_target(target, source)
        if obj is None:
            issues.append({'source': source, 'reason': 'source missing'})
            continue
        queue = deque([(source.rstrip('/'), obj, 0, source.rstrip('/'))])
        while queue:
            name, item, depth, base = queue.popleft()
            if len(plan) >= max_files:
                issues.append({'source': name, 'reason': 'file limit reached'})
                return plan, issues
            try:
                if item.is_dir():
                    if depth > max_depth:
                        issues.append({'source': name, 'reason': 'directory depth limit reached'})
                        continue
                    queue.extend((f'{name}/{child.name}', child, depth + 1, base)
                                 for child in sorted(item.iterdir(), key=lambda p: p.name))
                elif name not in seen:
                    seen.add(name)
                    rel = _output_path(name[len(base):] if name != base else item.name)
                    plan.append((name, item, rel))
            except Exception as error:
                issues.append({'source': name, 'reason': str(error)})
    return plan, issues


def find_manifest_text(t, manifest: Path, keyword: str, max_files: int, max_bytes: int) -> None:
    """Locate literal text in bounded indexed database files, without modifying the image."""
    needles = [(enc, keyword.encode(enc)) for enc in ("utf-8", "utf-16-le", "utf-16-be")]
    scanned = 0
    total_bytes = 0
    total_limit = 128 * 1024 * 1024
    lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
    # Scan compact application databases before potentially thousands of SQL table files.
    lines.sort(key=lambda line: Path(line.partition("\t")[2]).suffix.lower() not in {".db", ".sqlite", ".sqlite3"})
    for line in lines:
        size_s, sep, source = line.partition("\t")
        if not sep or not size_s.isdigit() or Path(source).suffix.lower() not in {".db", ".sqlite", ".sqlite3", ".ibd", ".myd"}:
            continue
        size = int(size_s)
        if size <= 0 or size > max_bytes or total_bytes + size > total_limit:
            continue
        if scanned >= max_files:
            break
        tp = _resolve_on_target(t, source)
        if tp is None:
            continue
        try:
            with tp.open("rb") as f:
                data = f.read(max_bytes + 1)
        except Exception:
            continue
        scanned += 1
        total_bytes += len(data)
        if len(data) > max_bytes:
            continue
        for enc, needle in needles:
            off = data.find(needle)
            if off >= 0:
                print(f"[HIT] {source} | encoding={enc} offset=0x{off:x} | literal={keyword}", flush=True)
                break
    print(f"[SEARCH] {scanned} indexed database files, {total_bytes:,} bytes scanned", flush=True)


class _ExtendPathsAction(argparse.Action):
    """Allow both `--ls a b` and repeated `--ls a --ls b` without overwriting earlier paths."""

    def __call__(self, parser, namespace, values, option_string=None):
        cur = list(getattr(namespace, self.dest, None) or [])
        if isinstance(values, list):
            cur.extend(values)
        elif values:
            cur.append(values)
        setattr(namespace, self.dest, cur)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generic read-only image & nested VM disk extractor (dissect.target)")
    ap.add_argument("--img", required=True, help="Disk image path (e.g. .E01 / .vmdk / .vhdx / .raw)")
    ap.add_argument("--guest", default="", help="Optional nested guest disk name filter (e.g. web, nas)")
    ap.add_argument("--volume-index", type=int, help="Select a filesystem by its zero-based index in the image volume inventory")
    ap.add_argument('--bitlocker-volume', help='Read-only NTFS access to a selected BitLocker volume by exact name')
    ap.add_argument('--bitlocker-credential-file', type=Path, help='File with one known BitLocker password or recovery key')
    ap.add_argument("--ls", nargs="+", action=_ExtendPathsAction, default=[], help="List one or more directories/files (repeatable)")
    ap.add_argument("--extract", nargs="+", action=_ExtendPathsAction, default=[], help="Extract one or more files or directories (repeatable)")
    ap.add_argument("--out", default="work", help="Destination directory for --extract (default: work)")
    ap.add_argument('--preserve-paths', action='store_true', help='Keep original hierarchy; automatically enabled for colliding destinations')
    ap.add_argument("--max-file-mb", type=float, default=200.0, help="Skip single files larger than this MB (default: 200)")
    ap.add_argument("--max-files", type=int, default=300, help="Max files to extract in one invocation (default: 300)")
    ap.add_argument("--max-depth", type=int, default=3, help="Max recursion depth for directory --extract (default: 3)")
    ap.add_argument("--manifest", type=Path, help="Indexed file list for --find-text")
    ap.add_argument("--find-text", default="", help="Find literal UTF-8/UTF-16 text in indexed database files")
    args = ap.parse_args()

    if not args.ls and not args.extract and not args.find_text:
        ap.error("Provide --ls, --extract, or --find-text")
    if args.find_text and (not args.manifest or not args.manifest.is_file()):
        ap.error("--find-text requires an existing --manifest")
    if bool(args.bitlocker_volume) != bool(args.bitlocker_credential_file):
        ap.error('specify both --bitlocker-volume and --bitlocker-credential-file')
    if args.volume_index is not None and (args.volume_index < 0 or args.bitlocker_volume or args.guest):
        ap.error("--volume-index requires a nonnegative index on the original image")

    img = Path(args.img).expanduser()
    if not img.exists():
        raise SystemExit(f"[ERR] Image not found: {img}")

    t = _open_target(img, args.guest)
    if args.volume_index is not None:
        volumes = list(t.volumes)
        index = args.volume_index
        if index >= len(volumes) or volumes[index].fs is None:
            ap.exit(1, "[ERR] Selected volume has no readable filesystem\n")
        t = SimpleNamespace(fs=volumes[index].fs, volumes=[])
    if args.bitlocker_volume:
        try:
            t = _unlock_bitlocker(t, args.bitlocker_volume, args.bitlocker_credential_file)
        except (ValueError, OSError) as error:
            ap.exit(1, f'[ERR] Cannot open selected BitLocker volume: {error}\n')

    if args.find_text:
        find_manifest_text(t, args.manifest, args.find_text, args.max_files, int(args.max_file_mb * 1024 * 1024))

    for lp in args.ls:
        print(f"=== LS: {lp} ===")
        tp = _resolve_on_target(t, lp)
        if tp is None:
            print("  (not found)")
            continue
        try:
            if tp.is_dir():
                entries = list(tp.iterdir())
                for e in sorted(entries, key=lambda x: x.name)[:200]:
                    is_d = e.is_dir()
                    sz = 0 if is_d else (e.stat().st_size if hasattr(e, "stat") else 0)
                    tag = "/" if is_d else ""
                    print(f"  {sz:>12,}  {e.name}{tag}")
                if len(entries) > 200:
                    print(f"  ... ({len(entries)} total entries, showing first 200)")
            else:
                sz = tp.stat().st_size if hasattr(tp, "stat") else 0
                print(f"  {sz:>12,}  {lp}")
        except Exception as e:
            print(f"  [ERR] {e}")

    if args.extract:
        out_dir = Path(args.out).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        max_bytes = int(args.max_file_mb * 1024 * 1024)
        plan, issues = _plan_extractions(t, args.extract, args.max_files, args.max_depth)
        preserve = args.preserve_paths or any(n > 1 for n in Counter(str(rel).casefold() for _, _, rel in plan).values())
        marker = out_dir / f'.image-extract-{uuid4().hex}.json'
        receipt = {'format': 'image-extraction-v1', 'status': 'in_progress', 'image': str(img.resolve()),
                   'guest': args.guest, 'bitlocker_volume': args.bitlocker_volume, 'volume_index': args.volume_index,
                   'requested': args.extract, 'planned': len(plan), 'files': [], 'issues': issues}
        write_receipt(marker, receipt)
        for name, obj, relative in plan:
            try:
                dst = (out_dir / (_output_path(name) if preserve else relative)).resolve()
                if not dst.is_relative_to(out_dir):
                    raise ValueError('destination resolves outside output directory')
                ok, size, status, digest = _copy_file(obj, dst, max_bytes)
                if ok:
                    receipt['files'].append({'source': name, 'path': dst.relative_to(out_dir).as_posix(), 'size': size, 'sha256': digest})
                else:
                    issues.append({'source': name, 'reason': status})
            except ValueError as error:
                issues.append({'source': name, 'reason': str(error)})
        receipt['status'] = 'incomplete' if issues else 'complete'
        write_receipt(marker, receipt)
        for row in receipt['files'][:15]:
            print(f"[OK] {row['source']} -> {out_dir / row['path']} ({row['size']:,} B)")
        for issue in issues[:15]:
            print(f"[SKIP] {issue['source']}: {issue['reason']}")
        print(f"[{receipt['status'].upper()}] Extracted {len(receipt['files'])}/{len(plan)} file(s); receipt={marker}", flush=True)
        if issues:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
