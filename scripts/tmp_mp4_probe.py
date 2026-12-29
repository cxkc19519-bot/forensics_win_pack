# -*- coding: utf-8 -*-
"""纯字节级 MP4/ISO-BMFF 解析（零第三方依赖），用于检材10的 1.mp4。
输出：ftyp/moov 定位与长度、mvhd、trak/tkhd、mdhd、stsd、stts、elst、ctts、udta/meta/keys/ilst
"""
import struct, sys, os

PATH = r"E:\检材\10\1.mp4"
data = open(PATH, "rb").read()
N = len(data)
print("filesize =", N)
print("head hex =", data[:32].hex())
print()

def u32(o): return struct.unpack(">I", data[o:o+4])[0]
def u16(o): return struct.unpack(">H", data[o:o+2])[0]
def u64(o): return struct.unpack(">Q", data[o:o+8])[0]

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"edts",
              b"mvex", b"dinf", b"edia", b"mfra"}

def boxes(off, end, depth=0, path=""):
    res = []
    p = off
    while p + 8 <= end:
        size = u32(p)
        typ = data[p+4:p+8]
        hdr = 8
        if size == 1:
            size = u64(p+8); hdr = 16
        elif size == 0:
            size = end - p
        if size < hdr or p + size > end:
            print("  "*depth + "!! bad box at %d %r size=%d" % (p, typ, size))
            break
        res.append((p, size, typ, depth, path))
        if typ in CONTAINERS:
            boxes(p+hdr, p+size, depth+1, path + "/" + typ.decode("latin1"))
        p += size
    return res

top = boxes(0, N)
allboxes = top
for p, size, typ, depth, path in top:
    print("TOP  off=%-12d size=%-12d type=%s" % (p, size, typ.decode("latin1")))

# 递归收集
def collect(off, end, out, depth=0, path=""):
    p = off
    while p + 8 <= end:
        size = u32(p); typ = data[p+4:p+8]; hdr = 8
        if size == 1: size = u64(p+8); hdr = 16
        elif size == 0: size = end - p
        if size < hdr or p+size > end: break
        out.append((p, size, typ, path))
        if typ in CONTAINERS:
            collect(p+hdr, p+size, out, depth+1, path + "/" + typ.decode("latin1"))
        p += size

allb = []
collect(0, N, allb)
print("\n== 全部 box ==")
for p, size, typ, path in allb:
    print("  off=%-12d size=%-12d %-6s path=%s" % (p, size, typ.decode("latin1"), path or "/"))

def find(typ, path=None):
    r = [(p, s) for p, s, t, pa in allb if t == typ and (path is None or pa == path)]
    return r

print()
moov = find(b"moov")
print("moov:", moov)
mvhd = find(b"mvhd")
for p, s in mvhd:
    ver = data[p+8]
    if ver == 1:
        ct, mt = u64(p+24), u64(p+32); ts, dur = u32(p+40), u64(p+44)
    else:
        ct, mt = u32(p+16), u32(p+20); ts, dur = u32(p+24), u32(p+28)
    print("mvhd ver=%d timescale=%d duration=%d  -> %.6f s" % (ver, ts, dur, dur/ts))
    print("  creation=%d modification=%d" % (ct, mt))

# tkhd
for p, s in find(b"tkhd"):
    ver = data[p+8]
    if ver == 1:
        tid = u32(p+24); w = u32(p+100); h = u32(p+104)
    else:
        tid = u32(p+16); w = u32(p+84); h = u32(p+88)
    print("tkhd track_id=%d width=%.4f height=%.4f (16.16 fixed)" % (tid, w/65536.0, h/65536.0))

# mdhd
for p, s in find(b"mdhd"):
    ver = data[p+8]
    if ver == 1:
        ts, dur = u32(p+32), u64(p+36)
    else:
        ts, dur = u32(p+20), u32(p+24)
    print("mdhd timescale=%d duration=%d -> %.9f s" % (ts, dur, dur/ts))

# elst
for p, s in find(b"elst"):
    ver = data[p+8]; cnt = u32(p+12)
    print("elst ver=%d entries=%d" % (ver, cnt))
    q = p+16
    for i in range(cnt):
        if ver == 1:
            d = u64(q); dur = u64(q+8); r = struct.unpack(">q", data[q+16:q+24])[0]; q += 24
        else:
            d = u32(q); dur = u32(q+4); r = struct.unpack(">i", data[q+8:q+12])[0]; q += 12
        print("   segment_duration=%d media_time=%d rate=%d" % (d, dur, r))

# stsd
for p, s in find(b"stsd"):
    ver = data[p+8]; cnt = u32(p+16)
    print("stsd entries=%d" % cnt)
    q = p+20
    for i in range(cnt):
        sz = u32(q); fmt = data[q+4:q+8]
        print("   sample entry: size=%d format=%s" % (sz, fmt.decode("latin1")))
        if fmt in (b"vide", b"s263", b"mp4v"):
            w = u16(q+8+24); h = u16(q+8+26)
            hw = u32(q+8+28); hh = u32(q+8+32)
            print("      width=%d height=%d  (horiz res %.2f vert res %.2f)" % (w, h, u32(q+8+36)/65536.0, u32(q+8+40)/65536.0))
        q += sz

# stts -> 帧数
for p, s in find(b"stts"):
    cnt = u32(p+12); q = p+16; total = 0
    ent = []
    for i in range(cnt):
        c = u32(q); d = u32(q+4); q += 8
        total += c; ent.append((c, d))
    print("stts entries=%d total samples(frames)=%d  %s" % (cnt, total, ent[:10]))

# stsz
for p, s in find(b"stsz"):
    ssz = u32(p+16); cnt = u32(p+20)
    print("stsz sample_size=%d sample_count=%d" % (ssz, cnt))

# stco / co64
for p, s in find(b"stco"):
    cnt = u32(p+12); q = p+16
    offs = [u32(q+8*i) for i in range(cnt)]
    print("stco count=%d first=%s last=%s" % (cnt, offs[:5], offs[-3:]))
for p, s in find(b"co64"):
    cnt = u32(p+12); q = p+16
    offs = [u64(q+8*i) for i in range(cnt)]
    print("co64 count=%d" % cnt)

# ctts
for p, s in find(b"ctts"):
    cnt = u32(p+12); q = p+16; tot=0; ent=[]
    for i in range(cnt):
        c = u32(q); o = u32(q+4); q += 8; ent.append((c,o)); 
    print("ctts entries=%d (first 6) %s" % (cnt, ent[:6]))

# edts (track-level elst)
for p, s in find(b"edts"):
    print("edts at %d size %d" % (p, s))

# udta / meta / keys / ilst
print("\n== udta 链路 ==")
for p, s, t, pa in allb:
    if t in (b"udta", b"meta", b"keys", b"ilst", b"mdta", b"free", b"skip"):
        print("  off=%-12d size=%-12d %-6s path=%s" % (p, s, t.decode("latin1"), pa or "/"))

# meta 详细
for p, s, t, pa in allb:
    if t == b"meta":
        body = p+8
        ver = data[body]
        if ver == 0:
            inner_off = body+4
            flags = 0
        else:
            inner_off = body+8
        print("meta at %d size=%d ver=%d inner_start=%d" % (p, s, ver, inner_off))
        sub = []
        collect(inner_off, p+s, sub)
        for q2, s2, t2, _ in sub:
            print("   child off=%-10d size=%-10d %s" % (q2, s2, t2.decode("latin1")))
        if sub and sub[0][2] == b"hdlr":
            print("   hdlr handler=%s" % data[sub[0][0]+16:sub[0][0]+20].decode("latin1"))

# keys
for p, s, t, pa in allb:
    if t == b"keys":
        ver = data[p+8]; cnt = u32(p+12)
        print("keys ver=%d entry_count=%d" % (ver, cnt))
        q = p+16
        for i in range(cnt):
            sz = u32(q); ns = u32(q+4)
            print("   key%d namespace=%d name=%r" % (i+1, ns, data[q+8:q+sz]))
            q += sz

# ilst
for p, s, t, pa in allb:
    if t in (b"ilst", b"iinf"):
        sub = []
        collect(p+8, p+s, sub)
        print("ilst children=%d" % len(sub))
        for q2, s2, t2, _ in sub:
            print("   item off=%d size=%d %s" % (q2, s2, t2.decode("latin1")))
            # 打印 data box
            sub2 = []
            collect(q2+8, q2+s2, sub2)
            for q3, s3, t3, _ in sub2:
                if t3 == b"data":
                    ver = data[q3+8]
                    idx = (data[q3+9]<<16)|(data[q3+10]<<8)|data[q3+11]
                    val = data[q3+16:q3+s3]
                    print("      data ver=%d %d len=%d raw=%r" % (ver, idx, len(val), val[:120]))