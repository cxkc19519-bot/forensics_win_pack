#!/usr/bin/env python3
"""Parse Windows RDP8 Bitmap Cache (Cache*.bin, 'RDP8bmp\\x00') into contact-sheet PNGs.

Offline reusable tool for computer forensics.
"""
import argparse
import struct
from pathlib import Path
from PIL import Image


def parse_rdp8_cache(path: Path):
    data = path.read_bytes()
    if not data.startswith(b"RDP8bmp\x00"):
        raise ValueError(f"{path} is not RDP8bmp format")
    ver = struct.unpack_from("<I", data, 8)[0]
    pos = 12
    tiles = []
    while pos + 12 <= len(data):
        key, w, h = struct.unpack_from("<QHH", data, pos)
        pos += 12
        if w == 0 or h == 0 or w > 512 or h > 512:
            break
        nbytes = w * h * 4
        if pos + nbytes > len(data):
            break
        raw = data[pos : pos + nbytes]
        pos += nbytes
        tiles.append((key, w, h, raw))
    return ver, tiles


def is_interesting_tile(im: Image.Image) -> bool:
    # Skip solid / near-solid monochrome tiles
    extrema = im.getextrema()
    return any((hi - lo) >= 12 for (lo, hi) in extrema)


def build_sheets(tiles, out_dir: Path, prefix: str, cols: int = 24, rows_per_sheet: int = 16):
    out_dir.mkdir(parents=True, exist_ok=True)
    kept = []
    for idx, (key, w, h, raw) in enumerate(tiles):
        im = Image.frombytes("RGBA", (w, h), raw, "raw", "BGRA").convert("RGB")
        if is_interesting_tile(im):
            kept.append((idx, key, im))
    per_sheet = cols * rows_per_sheet
    sheets = []
    for s_idx in range(0, len(kept), per_sheet):
        batch = kept[s_idx : s_idx + per_sheet]
        n_rows = (len(batch) + cols - 1) // cols
        canvas = Image.new("RGB", (cols * 64, n_rows * 64), (32, 32, 32))
        for i, (_, _, im) in enumerate(batch):
            r, c = divmod(i, cols)
            canvas.paste(im.resize((64, 64)), (c * 64, r * 64))
        out_p = out_dir / f"{prefix}_sheet_{s_idx // per_sheet:02d}.png"
        canvas.save(out_p, "PNG")
        sheets.append(out_p)
    return len(kept), sheets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("-o", "--out", type=Path, required=True)
    args = ap.parse_args()
    for f in args.files:
        ver, tiles = parse_rdp8_cache(f)
        kept, sheets = build_sheets(tiles, args.out, f.stem)
        print(f"{f.name}: ver={ver}, total_tiles={len(tiles)}, interesting={kept}, sheets={len(sheets)}")
        for s in sheets:
            print(" ", s)


if __name__ == "__main__":
    main()
