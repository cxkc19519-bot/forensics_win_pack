#!/usr/bin/env python3
"""
通用离线隐写 / 图种 / 尾随数据 / 损坏图片头扫描与提取器（零硬编码）。
用法：
  python3 scripts/common/stego_scan.py <文件路径> [--extract-dir <输出目录>]
"""
import argparse
import re
import struct
import zlib
from pathlib import Path

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"IEND\xaeB`\x82"


def show_trailing(label: str, tail: bytes):
    print(f"  [!] {label}: {len(tail)} 字节")
    print(f"      hex(前64B): {tail[:64].hex()}")
    try:
        txt = tail.decode("utf-8", errors="replace")
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", ".", txt)
        print(f"      utf8预览  : {cleaned[:300]!r}")
    except Exception:
        pass
    if tail.startswith(b"\xff\xd8\xff"):
        print("      -> 尾随数据以 JPEG (FFD8FF) 开头（疑似双 JPEG 图种）！")
    elif tail.startswith(PNG_MAGIC):
        print("      -> 尾随数据以 PNG 开头！")
    elif tail.startswith(b"PK\x03\x04"):
        print("      -> 尾随数据以 ZIP (PK0304) 开头！")


def scan_jpeg(data: bytes, out_dir: Path | None):
    # 找到所有完整 JPEG SOI (FFD8FF) 与 EOI (FFD9)
    sois = [m.start() for m in re.finditer(b"\xff\xd8\xff", data)]
    eois = [m.start() for m in re.finditer(b"\xff\xd9", data)]
    if not sois:
        return
    print(f"[JPEG] 检测到 {len(sois)} 个 FFD8FF (SOI): {sois[:10]}")
    print(f"[JPEG] 检测到 {len(eois)} 个 FFD9 (EOI): {eois[:10]}")

    # 切分可能的多段 JPEG（跳过极小的 EXIF 缩略图 < 2048B 除非有第二段大图）
    if len(sois) > 1 and eois:
        idx = 1
        for s in sois[1:]:
            # 只关注在第一个 EOI 之后的完整嵌入 JPEG，或大于 10KB 的
            if s > 4096:
                end_candidates = [e + 2 for e in eois if e > s]
                end = end_candidates[-1] if end_candidates else len(data)
                chunk = data[s:end]
                print(f"  [!] 发现疑似嵌入 JPEG #{idx}: offset={s}, len={len(chunk)} 字节")
                if out_dir:
                    out_dir.mkdir(parents=True, exist_ok=True)
                    ep = out_dir / f"embedded_{idx}.jpg"
                    ep.write_bytes(chunk)
                    print(f"      已提取 -> {ep}")
                idx += 1

    if eois:
        last_eoi_end = eois[-1] + 2
        if last_eoi_end < len(data):
            show_trailing(f"最后一个 FFD9 (off={eois[-1]}) 后存在尾随数据", data[last_eoi_end:])
        # 同时检查第一个 FFD9 后紧跟的非 JPEG 尾随
        if len(eois) > 1:
            first_eoi_end = eois[0] + 2
            if first_eoi_end < len(data) and not data[first_eoi_end:].startswith(b"\xff\xd8\xff"):
                gap = data[first_eoi_end : min(len(data), first_eoi_end + 256)]
                if any(32 <= b < 127 for b in gap):
                    print(f"  [i] 首个 FFD9 (off={eois[0]}) 后 128B 预览: {gap[:128]!r}")


def scan_png(data: bytes, out_dir: Path | None):
    has_ihdr = data[12:16] == b"IHDR"
    if not data.startswith(PNG_MAGIC) and not has_ihdr:
        return
    print(f"[PNG] 魔数完整={data.startswith(PNG_MAGIC)}, IHDR@12={has_ihdr}")
    if has_ihdr and len(data) >= 33:
        w, h = struct.unpack(">II", data[16:24])
        ihdr_body = data[12:29]
        stored_crc = struct.unpack(">I", data[29:33])[0]
        calc_crc = zlib.crc32(ihdr_body) & 0xFFFFFFFF
        print(f"  IHDR: {w}x{h}, stored_crc={stored_crc:#010x}, calc_crc={calc_crc:#010x}, match={stored_crc==calc_crc}")
        if stored_crc != calc_crc:
            print("  [!] IHDR CRC 不匹配，尝试修复宽高（0..4096）...")
            rest = data[24:29]
            for nw in range(1, 4097):
                if (zlib.crc32(b"IHDR" + struct.pack(">II", nw, h) + rest) & 0xFFFFFFFF) == stored_crc:
                    print(f"  [✓] 命中真实宽度: {nw}x{h}")
                    break
            for nh in range(1, 4097):
                if (zlib.crc32(b"IHDR" + struct.pack(">II", w, nh) + rest) & 0xFFFFFFFF) == stored_crc:
                    print(f"  [✓] 命中真实高度: {w}x{nh}")
                    break
    iend = data.find(PNG_IEND)
    if iend != -1 and iend + 8 < len(data):
        show_trailing(f"IEND (off={iend}) 后存在尾随数据", data[iend + 8 :])


def scan_zip(data: bytes):
    eocd = data.rfind(b"PK\x05\x06")
    if eocd != -1 and eocd + 22 <= len(data):
        clen = struct.unpack_from("<H", data, eocd + 20)[0]
        end = eocd + 22 + clen
        if end < len(data):
            show_trailing(f"ZIP EOCD (off={eocd}, comment={clen}) 后存在尾随数据", data[end:])


def main():
    ap = argparse.ArgumentParser(description="通用隐写/图种/尾随扫描器")
    ap.add_argument("file", help="待扫描文件路径")
    ap.add_argument("--extract-dir", default="", help="将嵌入 JPEG 提取到此目录（可选）")
    args = ap.parse_args()

    p = Path(args.file)
    data = p.read_bytes()
    out_dir = Path(args.extract_dir) if args.extract_dir else None
    print(f"=== {p.name} ({len(data)} bytes) ===")
    print(f"head(16B): {data[:16].hex()} | tail(16B): {data[-16:].hex()}")
    scan_jpeg(data, out_dir)
    scan_png(data, out_dir)
    scan_zip(data)


if __name__ == "__main__":
    main()
