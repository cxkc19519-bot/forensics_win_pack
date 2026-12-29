#!/usr/bin/env python3
"""Decrypt PC WeChat XOR-encoded .dat image files to original format (+ clean PNG).

Offline reusable tool for computer forensics.
"""
import argparse
from pathlib import Path
from PIL import Image

MAGICS = [
    ("jpg", b"\xff\xd8\xff"),
    ("png", b"\x89PNG"),
    ("gif", b"GIF8"),
    ("bmp", b"BM"),
    ("webp", b"RIFF"),
]


def decrypt_dat(src: Path, out_dir: Path, make_clean_png: bool = True):
    data = src.read_bytes()
    if len(data) < 4:
        raise ValueError(f"{src} too small")
    for ext, magic in MAGICS:
        key = data[0] ^ magic[0]
        if bytes(b ^ key for b in data[: len(magic)]) == magic:
            dec = bytes(b ^ key for b in data)
            out_dir.mkdir(parents=True, exist_ok=True)
            out_raw = out_dir / f"{src.stem}.{ext}"
            out_raw.write_bytes(dec)
            clean_p = None
            if make_clean_png:
                im = Image.open(out_raw).convert("RGB")
                clean_p = out_dir / f"{src.stem}_clean.png"
                im.save(clean_p, "PNG")
            return ext, key, out_raw, clean_p
    raise ValueError(f"Unknown image magic for {src}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("-o", "--out", type=Path, required=True)
    args = ap.parse_args()
    for f in args.files:
        ext, key, out_raw, clean_p = decrypt_dat(f, args.out)
        print(f"[OK] {f.name} -> {out_raw} (fmt={ext}, xor=0x{key:02X}, clean={clean_p})")


if __name__ == "__main__":
    main()
