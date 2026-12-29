#!/usr/bin/env python3
"""
100% generic offline Cobalt Strike Stager / Beacon static config parser.
Supports:
- Single file or directory scan (--input <file_or_dir>)
- Unpacking x64/x86 Cobalt Strike HTTP stager shellcode (4-byte rolling XOR key + PE/reflective DLL)
- Scanning raw/PE Beacon payloads for CS 4.x (XOR 0x2e), CS 3.x (XOR 0x69), or unmasked (XOR 0x00) TLV config blocks
- Extracting Watermark (license-id, type=0x25), C2 Server, Port, SleepTime, Jitter, UserAgent, URIs, SpawnTo, PublicKey
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

TLV_NAMES = {
    0x0001: ("BeaconType", "short"),
    0x0002: ("Port", "short"),
    0x0003: ("SleepTime_ms", "int"),
    0x0004: ("MaxGetSize", "int"),
    0x0005: ("Jitter_pct", "short"),
    0x0006: ("MaxDNS", "short"),
    0x0007: ("PublicKey", "bytes"),
    0x0008: ("C2Server", "str"),
    0x0009: ("UserAgent", "str"),
    0x000A: ("HttpPostUri", "str"),
    0x000E: ("SpawnTo", "str"),
    0x000F: ("PipeName", "str"),
    0x001A: ("HttpGet_Verb", "str"),
    0x001B: ("HttpPost_Verb", "str"),
    0x001D: ("SpawnTo_x86", "str"),
    0x001E: ("SpawnTo_x64", "str"),
    0x0025: ("Watermark_LicenseID", "int"),
    0x0026: ("StageCleanup", "short"),
    0x0027: ("CFGCaution", "short"),
    0x0028: ("KillDate", "int"),
    0x0037: ("WatermarkHash", "str"),
}

MAGIC_PLAIN = b"\x00\x01\x00\x01\x00\x02"


def xor_single(data: bytes, key: int) -> bytes:
    if key == 0:
        return data
    return bytes(b ^ key for b in data)


def try_unpack_cs_stager(data: bytes) -> list[tuple[str, bytes]]:
    """If data looks like a CS HTTP stager payload (rolling 4-byte XOR stub + PE), try unpacking it."""
    out: list[tuple[str, bytes]] = []
    # Classic CS x64/x86 stager: stub ends with 4-byte XOR key followed by 4-byte size^key and XORed MZ/PE
    # Scan for MZ (0x4d 0x5a) or reflective loader header produced by 4-byte rolling XOR in first 128 bytes
    if len(data) < 4096:
        return out
    for off in range(0, min(128, len(data) - 16)):
        # Candidate 4-byte key at data[off:off+4]
        key = struct.unpack_from("<I", data, off)[0]
        if key == 0:
            continue
        # Next 4 bytes = length ^ key (or directly payload ^ key)
        for start_delta in (8, 4):
            p0 = off + start_delta
            if p0 + 64 >= len(data):
                continue
            w0 = struct.unpack_from("<I", data, p0)[0] ^ key
            # Check for 'MZ' (0x5a4d) or 'MZRE' / 'MZAR'
            if (w0 & 0xFFFF) == 0x5A4D:
                # Unpack rolling XOR (each 4-byte dword XORed with running key)
                raw = bytearray()
                cur_key = key
                limit = min(len(data), p0 + 512 * 1024)
                for pos in range(p0, limit - 3, 4):
                    enc = struct.unpack_from("<I", data, pos)[0]
                    dec = enc ^ cur_key
                    raw += struct.pack("<I", dec)
                    cur_key = enc  # rolling XOR used by CS stager
                out.append((f"stager_rolling_xor@off={off}", bytes(raw)))
                # Also try static 4-byte repeating XOR
                raw2 = bytearray()
                kbytes = data[off : off + 4]
                for idx, b in enumerate(data[p0:limit]):
                    raw2.append(b ^ kbytes[idx & 3])
                out.append((f"stager_static4_xor@off={off}", bytes(raw2)))
                return out
    return out


def parse_tlv(buf: bytes) -> dict[str, object]:
    pos = 0
    res: dict[str, object] = {}
    while pos + 6 <= len(buf):
        t, vtype, vlen = struct.unpack_from(">HHH", buf, pos)
        pos += 6
        if t == 0 or vlen == 0 or pos + vlen > len(buf):
            break
        val = buf[pos : pos + vlen]
        pos += vlen
        name, kind = TLV_NAMES.get(t, (f"Field_0x{t:04x}", "bytes"))
        if kind == "short" and vlen >= 2:
            res[name] = struct.unpack_from(">H", val, 0)[0]
        elif kind == "int" and vlen >= 4:
            res[name] = struct.unpack_from(">I", val, 0)[0]
        elif kind == "str":
            s = val.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            if s:
                res[name] = s
        else:
            if name == "PublicKey":
                res["PublicKey_SHA256"] = hashlib.sha256(val).hexdigest()
                res["PublicKey_len"] = vlen
            elif vtype == 3:
                s = val.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
                if s and all(32 <= ord(c) < 127 for c in s[:16]):
                    res[name] = s
    return res


def scan_buffer(buf: bytes) -> list[tuple[int, int, dict[str, object]]]:
    hits = []
    for key in (0x2E, 0x69, 0x00):
        pat = xor_single(MAGIC_PLAIN, key)
        idx = buf.find(pat)
        if idx != -1:
            chunk = xor_single(buf[idx : idx + 4096], key)
            parsed = parse_tlv(chunk)
            if parsed:
                hits.append((key, idx, parsed))
    return hits


def analyze_file(path: Path) -> bool:
    try:
        data = path.read_bytes()
    except Exception:
        return False
    if len(data) < 64:
        return False
    candidates: list[tuple[str, bytes]] = [("raw", data)]
    candidates.extend(try_unpack_cs_stager(data))
    found_any = False
    for label, buf in candidates:
        hits = scan_buffer(buf)
        for key, off, parsed in hits:
            found_any = True
            print(f"[HIT] {path} ({label}, xor=0x{key:02x}, offset=0x{off:x})")
            for k, v in parsed.items():
                extra = f" ({v/1000:.1f}s)" if k == "SleepTime_ms" and isinstance(v, int) else ""
                print(f"  {k}: {v}{extra}")
    return found_any


def main():
    ap = argparse.ArgumentParser(description="Offline Cobalt Strike Stager/Beacon static config parser")
    ap.add_argument("--input", required=True, help="File or directory to scan")
    args = ap.parse_args()
    p = Path(args.input).expanduser().resolve()
    total_hits = 0
    if p.is_file():
        if analyze_file(p):
            total_hits += 1
    elif p.is_dir():
        for f in sorted(p.rglob("*")):
            if f.is_file() and f.stat().st_size >= 1024 and f.stat().st_size <= 20 * 1024 * 1024:
                if analyze_file(f):
                    total_hits += 1
    if total_hits == 0:
        print(f"[INFO] No standard Cobalt Strike Beacon config found in {p}")


if __name__ == "__main__":
    main()
