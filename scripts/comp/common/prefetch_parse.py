#!/usr/bin/env python3
"""Parse Windows 10/11 Prefetch (.pf) files including MAM (Xpress Huffman) decompression.

Pure-Python offline reusable tool for computer forensics.
"""
import argparse
import datetime
import struct
from pathlib import Path


def decompress_xpress_huffman(src: bytes, uncomp_size: int) -> bytes:
    """Decompress Microsoft LZ77+Huffman (Xpress Huffman) stream used in Win10+ MAM Prefetch."""
    out = bytearray()
    pos = 0
    n = len(src)

    while len(out) < uncomp_size and pos < n:
        # 256 bytes = 512 4-bit Huffman code lengths
        if pos + 256 > n:
            break
        lengths = []
        for b in src[pos : pos + 256]:
            lengths.append(b & 0x0F)
            lengths.append(b >> 4)
        pos += 256

        # Build canonical Huffman table (15-bit lookup)
        bl_count = [0] * 16
        for l in lengths:
            if l:
                bl_count[l] += 1
        next_code = [0] * 16
        code = 0
        for bits in range(1, 16):
            code = (code + bl_count[bits - 1]) << 1
            next_code[bits] = code

        # 32768-entry fast lookup table: (symbol, bitlen)
        table = [None] * 32768
        for sym, l in enumerate(lengths):
            if l:
                c = next_code[l]
                next_code[l] += 1
                shift = 15 - l
                base = c << shift
                fill = 1 << shift
                for k in range(base, base + fill):
                    table[k] = (sym, l)

        # Bitstream reader (two 16-bit LE words prefetched)
        def read_u16():
            nonlocal pos
            if pos + 2 <= n:
                v = struct.unpack_from("<H", src, pos)[0]
                pos += 2
                return v
            elif pos < n:
                v = src[pos]
                pos += 1
                return v
            return 0

        bits_buf = (read_u16() << 16) | read_u16()
        bits_cnt = 32

        def ensure_bits():
            nonlocal bits_buf, bits_cnt
            if bits_cnt < 16:
                bits_buf |= read_u16() << (16 - bits_cnt)
                bits_cnt += 16

        def read_bits(k):
            nonlocal bits_buf, bits_cnt
            if k == 0:
                return 0
            val = bits_buf >> (32 - k)
            bits_buf = (bits_buf << k) & 0xFFFFFFFF
            bits_cnt -= k
            ensure_bits()
            return val

        block_end = min(len(out) + 65536, uncomp_size)
        while len(out) < block_end:
            idx = bits_buf >> 17
            entry = table[idx]
            if entry is None:
                raise ValueError(f"Invalid Huffman code at out={len(out)}")
            sym, blen = entry
            bits_buf = (bits_buf << blen) & 0xFFFFFFFF
            bits_cnt -= blen
            ensure_bits()

            if sym < 256:
                out.append(sym)
            else:
                if sym == 256 and len(out) >= uncomp_size:
                    break
                sym -= 256
                match_len = sym & 0x0F
                off_bits = sym >> 4
                if match_len == 15:
                    b = src[pos]
                    pos += 1
                    if b == 255:
                        match_len = struct.unpack_from("<H", src, pos)[0]
                        pos += 2
                    else:
                        match_len = b + 15
                match_len += 3
                match_off = (1 << off_bits) + read_bits(off_bits)
                for _ in range(match_len):
                    if len(out) >= uncomp_size:
                        break
                    out.append(out[-match_off])
    return bytes(out)


def ft_to_str(ft: int) -> str:
    if ft == 0:
        return ""
    dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=ft / 10)
    return dt.astimezone(datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def parse_prefetch(path: Path):
    raw = path.read_bytes()
    if raw[:4] == b"MAM\x04":
        uncomp_size = struct.unpack_from("<I", raw, 4)[0]
        data = decompress_xpress_huffman(raw[8:], uncomp_size)
    else:
        data = raw

    version = struct.unpack_from("<I", data, 0)[0]
    sig = data[4:8]
    if sig != b"SCCA":
        raise ValueError(f"Invalid SCCA signature: {sig!r}")
    exe_name = data[16:76].decode("utf-16-le").split("\x00")[0]
    pf_hash = struct.unpack_from("<I", data, 76)[0]

    # Version 30 (Win10/11): run_count at 0xD0 (v30 rev2) or 0xC8 (v30 rev1)
    # 8 last run FILETIMEs start at 0x80 (8 * 8 = 64 bytes -> 0x80..0xBF)
    run_times = []
    for i in range(8):
        ft = struct.unpack_from("<Q", data, 0x80 + i * 8)[0]
        if ft:
            run_times.append((ft, ft_to_str(ft)))

    # In v30 (1903+), metrics_offset at 0x54; run_count is at 0xD0 if data[0xC8:0xCC]==0 else 0xC8
    rc_c8 = struct.unpack_from("<I", data, 0xC8)[0]
    rc_d0 = struct.unpack_from("<I", data, 0xD0)[0]
    run_count = rc_d0 if rc_c8 == 0 else rc_c8
    return {
        "file": path.name,
        "version": version,
        "exe_name": exe_name,
        "hash": f"{pf_hash:08X}",
        "run_count": run_count,
        "rc_0xC8": rc_c8,
        "rc_0xD0": rc_d0,
        "run_times": run_times,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=Path)
    args = ap.parse_args()
    for f in args.files:
        info = parse_prefetch(f)
        print(f"=== {info['file']} ===")
        print(f"  version={info['version']} exe={info['exe_name']} hash={info['hash']}")
        print(f"  run_count={info['run_count']} (0xC8={info['rc_0xC8']}, 0xD0={info['rc_0xD0']})")
        for i, (ft, s) in enumerate(info["run_times"], 1):
            print(f"  last_run[{i}]: {s} (raw={ft})")


if __name__ == "__main__":
    main()
