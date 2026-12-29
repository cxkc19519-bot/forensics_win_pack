#!/usr/bin/env python3
"""
通用离线 SQLite WAL 历史帧解码器（零硬编码，适用于任意 iOS/Android SQLite 数据库）。
用法示例：
  python3 scripts/common/wal_dump.py --db Photos.sqlite --wal Photos.sqlite-wal --table ZASSET --rowid 1 --cols ZFILENAME,ZUUID,ZTRASHEDDATE
  python3 scripts/common/wal_dump.py --db Photos.sqlite --wal Photos.sqlite-wal --table ZADDITIONALASSETATTRIBUTES --rowid 1 --contains IMG_0001
"""
import argparse
import json
import sqlite3
import struct
from pathlib import Path


def read_varint(buf: bytes, off: int):
    val = 0
    for i in range(8):
        b = buf[off + i]
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            return val, off + i + 1
    b = buf[off + 8]
    return (val << 8) | b, off + 9


def parse_record(buf: bytes, off: int):
    hdr_len, p = read_varint(buf, off)
    hdr_end = off + hdr_len
    stypes = []
    while p < hdr_end:
        st, p = read_varint(buf, p)
        stypes.append(st)
    vals = []
    for st in stypes:
        if st == 0:
            vals.append(None)
        elif st == 1:
            vals.append(struct.unpack_from(">b", buf, p)[0]); p += 1
        elif st == 2:
            vals.append(struct.unpack_from(">h", buf, p)[0]); p += 2
        elif st == 3:
            vals.append(int.from_bytes(buf[p:p+3], "big", signed=True)); p += 3
        elif st == 4:
            vals.append(struct.unpack_from(">i", buf, p)[0]); p += 4
        elif st == 5:
            vals.append(int.from_bytes(buf[p:p+6], "big", signed=True)); p += 6
        elif st == 6:
            vals.append(struct.unpack_from(">q", buf, p)[0]); p += 8
        elif st == 7:
            vals.append(struct.unpack_from(">d", buf, p)[0]); p += 8
        elif st == 8:
            vals.append(0)
        elif st == 9:
            vals.append(1)
        elif st >= 12 and st % 2 == 0:
            n = (st - 12) // 2
            raw = buf[p:p+n]; p += n
            vals.append(f"<blob:{n}B:{raw[:16].hex()}>")
        elif st >= 13 and st % 2 == 1:
            n = (st - 13) // 2
            vals.append(buf[p:p+n].decode("utf-8", errors="replace")); p += n
    return vals


def iter_leaf_cells(page: bytes):
    if not page or page[0] != 0x0D:
        return
    num_cells = struct.unpack_from(">H", page, 3)[0]
    for i in range(num_cells):
        c_off = struct.unpack_from(">H", page, 8 + 2 * i)[0]
        if c_off >= len(page):
            continue
        try:
            plen, p = read_varint(page, c_off)
            rowid, p = read_varint(page, p)
            if p < len(page):
                yield rowid, plen, p
        except Exception:
            continue


def main():
    ap = argparse.ArgumentParser(description="通用 SQLite WAL 历史帧解码器")
    ap.add_argument("--db", required=True, help="主 SQLite 数据库路径（只读获取表结构）")
    ap.add_argument("--wal", required=True, help="对应的 -wal 文件路径")
    ap.add_argument("--table", required=True, help="目标表名")
    ap.add_argument("--rowid", type=int, default=None, help="过滤指定 rowid（可选）")
    ap.add_argument("--contains", default="", help="过滤页面包含的 ASCII/UTF-8 字符串（可选）")
    ap.add_argument("--cols", default="", help="仅输出指定逗号分隔列名（默认输出全部非空列）")
    ap.add_argument("--limit", type=int, default=10, help="最多输出匹配帧数（默认 10）")
    args = ap.parse_args()

    con = sqlite3.connect(f"file:{Path(args.db).resolve()}?mode=ro&immutable=1", uri=True)
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({args.table})")]
    con.close()
    if not cols:
        raise SystemExit(f"错误：表 {args.table} 不存在或无列")

    wal = Path(args.wal).read_bytes()
    if len(wal) < 32:
        raise SystemExit("错误：WAL 文件过小")
    magic, fmt, page_size, ckpt, salt1, salt2, _, _ = struct.unpack_from(">IIIIIIII", wal, 0)
    frame_size = 24 + page_size
    nframes = (len(wal) - 32) // frame_size
    print(f"[WAL] magic={magic:#x} page_size={page_size} frames={nframes} table={args.table} ncols={len(cols)}")

    needle = args.contains.encode("utf-8") if args.contains else None
    want_cols = [c.strip() for c in args.cols.split(",") if c.strip()] if args.cols else None

    hits = 0
    seen_vals = set()
    for fi in range(nframes):
        foff = 32 + fi * frame_size
        pgno, db_sz, fs1, fs2 = struct.unpack_from(">IIII", wal, foff)
        page = wal[foff + 24 : foff + 24 + page_size]
        if page[0] != 0x0D:
            continue
        if needle and needle not in page:
            continue
        for rowid, plen, poff in iter_leaf_cells(page):
            if args.rowid is not None and rowid != args.rowid:
                continue
            try:
                vals = parse_record(page, poff)
            except Exception:
                continue
            if len(vals) != len(cols):
                continue
            rec = dict(zip(cols, vals))
            out = {k: rec.get(k) for k in want_cols} if want_cols else {k: v for k, v in rec.items() if v is not None}
            sig = json.dumps(out, sort_keys=True, ensure_ascii=False, default=str)
            if sig in seen_vals:
                continue
            seen_vals.add(sig)
            print(f"\n--- frame={fi} pgno={pgno} rowid={rowid} salt_ok={fs1==salt1 and fs2==salt2} ---")
            print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
            hits += 1
            if hits >= args.limit:
                print(f"\n[Reached limit={args.limit}]")
                return
    print(f"\n[Done] unique matches={hits}")


if __name__ == "__main__":
    main()
