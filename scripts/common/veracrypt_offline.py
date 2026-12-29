#!/usr/bin/env python3
"""Read-only VeraCrypt AES-XTS file-container triage, password verification and file extraction.

The native reader supports PBKDF2 + single AES-XTS, normal/hidden/backup
headers and common decrypted filesystems. Other ciphers, keyfiles and system
encryption require a compatible external VeraCrypt implementation.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import math
import os
import shutil
import struct
import subprocess
import tempfile
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass(frozen=True)
class VolumeHeader:
    offset: int
    prf: str
    iterations: int
    start: int
    length: int
    sector_size: int
    key: bytes


def _xts(data: bytes, key: bytes, unit: int) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.XTS(unit.to_bytes(16, "little"))).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def verify_header(header: bytes, password: str, host_size: int, offset: int = 0,
                  prf: str = "sha512", iterations: int = 500000) -> VolumeHeader | None:
    if len(header) != 512:
        return None
    key = hashlib.pbkdf2_hmac(prf, password.encode("utf-8"), header[:64], iterations, 64)
    plain = _xts(header[64:], key, 0)
    if plain[:4] != b"VERA":
        return None
    if zlib.crc32(plain[192:448]) & 0xffffffff != struct.unpack_from(">I", plain, 8)[0]:
        return None
    if zlib.crc32(plain[:188]) & 0xffffffff != struct.unpack_from(">I", plain, 188)[0]:
        return None
    start, length = struct.unpack_from(">QQ", plain, 44)
    flags, sector_size = struct.unpack_from(">II", plain, 60)
    if flags or sector_size not in (512, 1024, 2048, 4096):
        raise ValueError("Unsupported VeraCrypt system/in-place volume or sector size")
    if start < 131072 or length <= 0 or start % 512 or length % 512 or start + length > host_size:
        raise ValueError("Verified header contains invalid encrypted-area bounds")
    return VolumeHeader(offset, prf, iterations, start, length, sector_size, plain[192:256])


class VeraCryptStream(io.RawIOBase):
    """A seekable decrypted view that never writes the encrypted source."""

    def __init__(self, source, header: VolumeHeader):
        super().__init__()
        self.source = source
        self.header = header
        self.size = header.length
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.size}.get(whence)
        if base is None or base + offset < 0:
            raise ValueError("Invalid seek")
        self.position = base + offset
        return self.position

    def read(self, size=-1):
        remaining = max(0, self.size - self.position)
        size = remaining if size < 0 else min(size, remaining)
        if not size:
            return b""
        first = self.position // 512
        skip = self.position % 512
        count = (skip + size + 511) // 512
        absolute = self.header.start + first * 512
        self.source.seek(absolute)
        encrypted = self.source.read(count * 512)
        if len(encrypted) != count * 512:
            raise EOFError("Short encrypted volume read")
        unit = absolute // 512
        clear = b"".join(_xts(encrypted[i:i + 512], self.header.key, unit + i // 512)
                         for i in range(0, len(encrypted), 512))
        self.position += size
        return clear[skip:skip + size]

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def entropy(data: bytes) -> float:
    return -sum((count / len(data)) * math.log2(count / len(data)) for count in Counter(data).values()) if data else 0.0


def _sample_container(source, size: int) -> tuple[float, float, str]:
    source.seek(0)
    first = source.read(65536)
    source.seek(max(0, size - 65536))
    last = source.read(65536)
    return entropy(first), entropy(last), first[:16].hex()


def scan_manifest(target, manifest: Path, max_files: int = 100) -> list[dict]:
    """Rank sector-aligned files by size and entropy, independent of extensions."""
    candidates = []
    for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
        size_s, sep, path = line.partition("\t")
        if sep and size_s.isdigit():
            size = int(size_s)
            if size >= 256 * 1024 and size % 512 == 0 and not any(part.startswith("$") for part in path.split("/")):
                candidates.append((size, path))
    candidates.sort(key=lambda item: (item[0] % (1024 * 1024) == 0, item[0]), reverse=True)
    found = []
    seen = set()
    scanned = 0
    for size, path in candidates:
        if scanned >= max_files:
            break
        try:
            item = target.fs.path(path)
            st = item.stat()
            identity = (getattr(st, "st_dev", None), getattr(st, "st_ino", None), size)
            if identity[1] and identity in seen:
                continue
            seen.add(identity)
            with item.open("rb") as fh:
                first, last, magic = _sample_container(fh, size)
            scanned += 1
            if min(first, last) >= 7.97:
                found.append({"path": path, "size": size, "inode": identity[1], "head_entropy": first, "tail_entropy": last, "head_hex": magic})
        except Exception:
            continue
    print(f"[SCAN] {scanned} bounded file samples; {len(found)} high-entropy aligned candidates", flush=True)
    return found


def _header_offsets(size: int, mode: str) -> list[int]:
    offsets = {"normal": [0], "hidden": [65536], "backup": [size - 131072, size - 65536],
               "auto": [0, 65536, size - 131072, size - 65536]}[mode]
    return [off for off in offsets if 0 <= off <= size - 512]


def find_header(source, size: int, candidates: list[str], prfs: list[str], pim: int = 0,
                mode: str = "normal") -> tuple[int, VolumeHeader] | None:
    for off in _header_offsets(size, mode):
        source.seek(off)
        header = source.read(512)
        for i, password in enumerate(candidates, 1):
            for prf in prfs:
                iterations = 15000 + pim * 1000 if pim else (655331 if prf == "ripemd160" else 500000)
                found = verify_header(header, password, size, off, prf, iterations)
                if found:
                    return i, found
    return None


def hashcat_mask_candidate(source, mask: str, prf: str, runtime: int) -> str | None:
    """Optional bounded offline candidate search using an installed Hashcat backend."""
    modes_by_prf = {"sha512": 13721, "sha256": 13751, "ripemd160": 13711}
    if prf not in modes_by_prf:
        raise ValueError(f"Hashcat mask verification is unavailable for PRF {prf}")
    native = shutil.which("hashcat")
    if not native and os.name == "nt":
        for base in (Path(r"F:\forensics_tools\hashcat"), Path(r"D:\forensics_tools\hashcat"), Path(r"C:\forensics_tools\hashcat")):
            if base.is_dir():
                hits = sorted(base.rglob("hashcat.exe"))
                if hits:
                    native = str(hits[-1])
                    break
    prefix = [native] if native else []
    using_wsl = False
    if not prefix and os.name == "nt" and shutil.which("wsl.exe"):
        probe = subprocess.run(["wsl.exe", "--exec", "hashcat", "--version"], capture_output=True, timeout=15)
        if probe.returncode == 0:
            prefix = ["wsl.exe", "--exec", "hashcat"]
            using_wsl = True
    if not prefix:
        raise RuntimeError("Hashcat is unavailable (native executable or default WSL distribution)")
    with tempfile.TemporaryDirectory(prefix="vc-header-") as temp:
        header_path = Path(temp) / "header.bin"
        output = Path(temp) / "verified.txt"
        source.seek(0)
        header_path.write_bytes(source.read(512))
        def backend_path(path: Path) -> str:
            if using_wsl:
                return subprocess.check_output(["wsl.exe", "--exec", "wslpath", "-a", str(path)], text=True, encoding="utf-8", errors="replace", timeout=10).strip()
            return str(path)
        command = prefix + ["-m", str(modes_by_prf[prf]), "-a", "3", backend_path(header_path), mask,
                            "--runtime", str(runtime), "--potfile-disable", "--restore-disable", "--quiet",
                            "--outfile", backend_path(output), "--outfile-format", "2", "--outfile-autohex-disable", "-w", "1"]
        try:
            process = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=runtime + 75)
            status = {0: "finished", 1: "candidate mask exhausted", 2: "aborted", 3: "checkpoint abort", 4: "runtime budget exhausted (search incomplete)"}.get(process.returncode, "backend error")
            print(f"[HASHCAT] exit={process.returncode}: {status}", flush=True)
        except subprocess.TimeoutExpired:
            print("[HASHCAT] bounded verification timed out", flush=True)
        if output.is_file():
            return output.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    return None


def _open_filesystem(stream: VeraCryptStream):
    from dissect.target.filesystems.extfs import ExtFilesystem
    from dissect.target.filesystems.exfat import ExfatFilesystem
    from dissect.target.filesystems.fat import FatFilesystem
    from dissect.target.filesystems.ntfs import NtfsFilesystem
    for fs_type in (NtfsFilesystem, ExfatFilesystem, FatFilesystem, ExtFilesystem):
        stream.seek(0)
        if fs_type.detect(stream):
            stream.seek(0)
            return fs_type(stream)
    raise ValueError("Header verified, but decrypted filesystem is not supported or damaged")


def recycle_records(fs):
    """Pair Windows Recycle Bin metadata with its original data object."""
    import datetime
    import struct

    root = fs.path('/$RECYCLE.BIN')
    if not root.exists():
        return
    for sid in root.iterdir():
        if not sid.is_dir():
            continue
        for item in sid.iterdir():
            if not item.name.startswith('$I'):
                continue
            try:
                with item.open('rb') as src:
                    data = src.read(65536)
                version, size, filetime = struct.unpack_from('<QQQ', data)
                if version not in (1, 2):
                    continue
                if version == 2:
                    chars = struct.unpack_from('<I', data, 24)[0]
                    raw_path = data[28:28 + chars * 2]
                else:
                    raw_path = data[24:544]
                original = raw_path.decode('utf-16-le').rstrip('\0')
                deleted = datetime.datetime.fromtimestamp((filetime - 116444736000000000) / 10000000, datetime.timezone.utc)
                payload = sid.joinpath('$R' + item.name[2:])
                yield {'original': original, 'size': size, 'deleted_utc': deleted.isoformat(), 'metadata': str(item), 'data': str(payload), 'exists': payload.exists()}
            except (OSError, ValueError, struct.error, OverflowError):
                continue


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--img", help="Read source directly inside disk image")
    ap.add_argument("--path", help="Image-internal container path or local container file")
    ap.add_argument("--scan", type=Path, help="Scan existing size/path manifest from --img")
    ap.add_argument("--max-scan-files", type=int, default=100)
    ap.add_argument("--candidates", type=Path, help="UTF-8 file with one evidence-derived password per line")
    ap.add_argument("--prf", choices=["sha512", "sha256", "blake2s", "ripemd160"], default=None, action="append")
    ap.add_argument("--pim", type=int, default=0)
    ap.add_argument("--header-mode", choices=["normal", "hidden", "backup", "auto"], default="normal")
    ap.add_argument("--save-header", type=Path, help="Write only the first encrypted 512 bytes for external candidate verification")
    ap.add_argument("--hashcat-mask", help="Optional explicit bounded candidate mask, requires installed Hashcat")
    ap.add_argument("--mask-runtime", type=int, default=120, help="Hashcat runtime in seconds")
    ap.add_argument("--password-output", type=Path, help="Save only a candidate independently verified by the volume header")
    ap.add_argument("--ls", nargs="*", default=None)
    ap.add_argument("--recycle", action="store_true", help="List Recycle Bin original paths, deletion times and paired data paths")
    ap.add_argument("--extract", nargs="+", default=[])
    ap.add_argument("--out", type=Path, default=Path("work"))
    ap.add_argument("--max-file-mb", type=int, default=128)
    args = ap.parse_args()
    target = None
    if args.img:
        from dissect.target import Target
        target = Target.open(args.img)
    if args.scan:
        if target is None:
            ap.error("--scan requires --img")
        for item in scan_manifest(target, args.scan, args.max_scan_files):
            print(f"[CANDIDATE] {item['path']} size={item['size']} inode={item['inode']} head_entropy={item['head_entropy']:.4f} tail_entropy={item['tail_entropy']:.4f} head={item['head_hex']}")
        return
    if not args.path:
        ap.error("Provide --path or --scan")
    item = target.fs.path(args.path) if target else Path(args.path)
    size = item.stat().st_size
    with item.open("rb") as source:
        if args.save_header:
            encrypted_header = source.read(512)
            if len(encrypted_header) != 512:
                raise ValueError("Source is too short for a VeraCrypt header")
            args.save_header.parent.mkdir(parents=True, exist_ok=True)
            args.save_header.write_bytes(encrypted_header)
            print(f"[HEADER] {args.save_header} (512 B)")
        if args.candidates is None and not args.hashcat_mask:
            if not args.save_header:
                ap.error("Provide --candidates for verification or --save-header")
            return
        candidates = args.candidates.read_text(encoding="utf-8-sig").splitlines() if args.candidates else []
        prfs = args.prf or ["sha512", "sha256", "blake2s"]
        result = find_header(source, size, candidates, prfs, args.pim, args.header_mode)
        if result is None and args.hashcat_mask:
            if args.pim or args.header_mode != "normal" or len(prfs) != 1:
                ap.error("--hashcat-mask requires one explicit --prf, default PIM and normal header")
            candidate = hashcat_mask_candidate(source, args.hashcat_mask, prfs[0], args.mask_runtime)
            if candidate is not None:
                candidates = [candidate]
                result = find_header(source, size, candidates, prfs, 0, "normal")
        if result is None:
            raise SystemExit("No AES-XTS/PBKDF2 header verified for supplied candidates and parameters")
        index, header = result
        print(f"[VERIFIED] candidate line {index}, PRF={header.prf}, header_offset={header.offset}, iterations={header.iterations}, start={header.start}, length={header.length}")
        if args.password_output:
            args.password_output.parent.mkdir(parents=True, exist_ok=True)
            args.password_output.write_text(candidates[index - 1] + "\n", encoding="utf-8")
        fs = _open_filesystem(VeraCryptStream(source, header))
        print(f"[FILESYSTEM] {fs.__type__}")
        if args.recycle:
            import json
            for record in recycle_records(fs):
                print(json.dumps(record, ensure_ascii=False))
        for path in (args.ls if args.ls is not None else ["/"]):
            entry = fs.path(path)
            if entry.is_dir():
                for child in entry.iterdir():
                    try:
                        print(f"{'DIR' if child.is_dir() else child.stat().st_size} {child}")
                    except (OSError, ValueError) as exc:
                        print(f"[UNREADABLE] {child}: {exc}")
            else:
                print(entry.stat().st_size, entry)
        for path in args.extract:
            rel = PurePosixPath(path.lstrip("/"))
            if not rel.parts or ".." in rel.parts or any(":" in part or "\\" in part for part in rel.parts):
                raise ValueError("Unsafe extraction path")
            entry = fs.path(path)
            if entry.is_dir() or entry.stat().st_size > args.max_file_mb * 1024 * 1024:
                raise ValueError(f"Not a bounded single file: {path}")
            destination = args.out.joinpath(*rel.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with entry.open("rb") as src, destination.open("wb") as dst:
                while chunk := src.read(1024 * 1024):
                    dst.write(chunk)
            print(f"[EXTRACTED] {path} -> {destination}")


if __name__ == "__main__":
    main()
