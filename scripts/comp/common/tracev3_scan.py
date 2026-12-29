#!/usr/bin/env python3
"""Pure-Python macOS Unified Log (.tracev3 + .timesync) keyword & timestamp scanner.

Decompresses 0x600d (LZ4) chunks, resolves mach_continuous_time via timesync files,
and extracts matching strings + surrounding context (e.g., USB volume labels & UUIDs).
100% offline, zero third-party dependencies.
"""
import argparse
import datetime
import re
import struct
from pathlib import Path


def lz4_decompress_block(src: bytes, uncomp_size: int) -> bytes:
    out = bytearray()
    i = 0
    n = len(src)
    while i < n and len(out) < uncomp_size:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n or len(out) >= uncomp_size:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0:
            break
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        for _ in range(match_len):
            out.append(out[-offset])
    return bytes(out)


def parse_timesync(ts_dir: Path):
    """Return list of (boot_uuid_hex, numer, denom, wall_ns_at_sync, cont_time_at_sync)."""
    boots = []
    for p in sorted(ts_dir.glob("*.timesync")):
        data = p.read_bytes()
        pos = 0
        cur_boot = None
        while pos + 16 <= len(data):
            sig = struct.unpack_from("<H", data, pos)[0]
            if sig == 0xBBB0:  # Boot record (48 bytes)
                rec_len = struct.unpack_from("<H", data, pos + 2)[0]
                boot_uuid = data[pos + 8 : pos + 24].hex()
                numer, denom = struct.unpack_from("<II", data, pos + 24)
                wall_ns = struct.unpack_from("<Q", data, pos + 32)[0]
                cur_boot = (boot_uuid, numer or 1, denom or 1, wall_ns, 0)
                boots.append(cur_boot)
                pos += rec_len if rec_len >= 40 else 48
            elif sig == 0x20F0:  # Sync record (32 bytes)
                rec_len = struct.unpack_from("<H", data, pos + 2)[0]
                cont_time = struct.unpack_from("<Q", data, pos + 8)[0]
                wall_ns = struct.unpack_from("<Q", data, pos + 16)[0]
                if cur_boot:
                    boots.append((cur_boot[0], cur_boot[1], cur_boot[2], wall_ns, cont_time))
                pos += rec_len if rec_len >= 24 else 32
            else:
                pos += 4
    return boots


def cont_to_utc8(cont_time: int, header_numer: int, header_denom: int, header_cont: int, header_wall_sec: int, header_wall_usec: int):
    # Direct conversion using tracev3 file header anchor (0x1000 header chunk)!
    delta_ns = (cont_time - header_cont) * header_numer // header_denom
    base_ns = header_wall_sec * 1_000_000_000 + header_wall_usec * 1000
    ts_sec = (base_ns + delta_ns) / 1_000_000_000
    dt = datetime.datetime.fromtimestamp(ts_sec, tz=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def scan_tracev3(path: Path, pattern: re.Pattern):
    data = path.read_bytes()
    pos = 0
    numer, denom, h_cont, h_sec, h_usec = 1, 1, 0, 0, 0
    hits = []

    while pos + 16 <= len(data):
        tag, subtag, size = struct.unpack_from("<IIQ", data, pos)
        chunk = data[pos + 16 : pos + 16 + size]
        padded = (size + 7) & ~7
        pos += 16 + padded

        if tag == 0x00001000 and len(chunk) >= 40:
            # Header chunk: numer(4), denom(4), cont_time(8), tv_sec(8), tv_usec(4)
            numer, denom, h_cont, h_sec, h_usec = struct.unpack_from("<IIQQI", chunk, 0)
            if denom == 0:
                denom = 1
        elif tag == 0x0000600D and len(chunk) >= 16:
            # Compressed chunk (LZ4): alg(4)='bv41' or 0x100, uncomp_len(4), ...
            if chunk[:4] == b"bv41":
                uncomp_len, comp_len = struct.unpack_from("<II", chunk, 4)
                try:
                    dec = lz4_decompress_block(chunk[12 : 12 + comp_len], uncomp_len)
                except Exception:
                    continue
            else:
                # Standard tracev3 0x600d: unk(4), uncomp_size(4), magic 'bv41' at offset 8
                idx = chunk.find(b"bv41")
                if idx == -1 or idx + 12 > len(chunk):
                    continue
                uncomp_len, comp_len = struct.unpack_from("<II", chunk, idx + 4)
                try:
                    dec = lz4_decompress_block(chunk[idx + 12 : idx + 12 + comp_len], uncomp_len)
                except Exception:
                    continue

            if not pattern.search(dec):
                continue

            # Parse inner sub-chunks (0x6001 firehose / 0x6002 oversize) to get exact timestamps
            ipos = 0
            while ipos + 16 <= len(dec):
                itag, isub, isize = struct.unpack_from("<IIQ", dec, ipos)
                ichunk = dec[ipos + 16 : ipos + 16 + isize]
                ipos += 16 + ((isize + 7) & ~7)
                if not pattern.search(ichunk):
                    continue
                # Extract base continuous time from firehose header (offset 16 in 0x6001)
                ts_str = "?"
                if itag == 0x00006001 and len(ichunk) >= 24:
                    base_ct = struct.unpack_from("<Q", ichunk, 16)[0]
                    # Also scan for tracepoint records or use base_ct
                    ts_str = cont_to_utc8(base_ct, numer, denom, h_cont, h_sec, h_usec)
                elif itag == 0x00006002 and len(ichunk) >= 24:
                    ct = struct.unpack_from("<Q", ichunk, 16)[0]
                    ts_str = cont_to_utc8(ct, numer, denom, h_cont, h_sec, h_usec)
                for m in pattern.finditer(ichunk):
                    ctx = ichunk[max(0, m.start() - 80) : m.end() + 120]
                    printable = "".join(chr(b) if 32 <= b < 127 else " " for b in ctx)
                    printable = re.sub(r"\s+", " ", printable).strip()
                    hits.append((ts_str, path.name, m.group(0).decode("utf-8", errors="replace"), printable))
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("-p", "--pattern", required=True)
    args = ap.parse_args()
    pat = re.compile(args.pattern.encode("utf-8"), re.I)
    all_hits = []
    for f in args.files:
        all_hits.extend(scan_tracev3(f, pat))
    all_hits.sort(key=lambda x: x[0])
    print(f"Total hits: {len(all_hits)}")
    for ts, fn, kw, ctx in all_hits:
        print(f"  {ts} | {fn} | {kw:12s} | {ctx[:180]}")


if __name__ == "__main__":
    main()
