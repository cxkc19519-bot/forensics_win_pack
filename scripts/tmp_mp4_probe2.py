# -*- coding: utf-8 -*-
import struct
P=r"E:\检材\10\1.mp4"
d=open(P,'rb').read(); N=len(d)
def u32(o): return struct.unpack('>I',d[o:o+4])[0]
def u16(o): return struct.unpack('>H',d[o:o+2])[0]
def u64(o): return struct.unpack('>Q',d[o:o+8])[0]
def s32(o): return struct.unpack('>i',d[o:o+4])[0]

print("filesize",N)
print("moov off=32 size=24002 -> end",32+24002)
print("udta off=23937 size=97 ; meta off=23945 size=89 ; meta end",23945+89)
print("free off=24034 size=8 ; mdat off=24042 size",12229051,"end",24042+12229051)
print()
# udta 内容
print("udta bytes:", d[23937:23937+97].hex())
print()
print("meta bytes:", d[23945:23945+89])
print("meta hex:", d[23945:23945+89].hex())
print()
# stsd video
print("stsd@445 hex:", d[445:445+179].hex())
o=445+8+4+4  # size,type,ver/flags,entry_count
print("stsd entry_count",u32(445+12))
q=445+20
print("first sample entry size",u32(q),"fmt",d[q+4:q+8])
# VisualSampleEntry: 6 reserved + data_ref_index(2) + pre_defined(2)+reserved(2)+pre_defined(12) + w(2) h(2)
b=q+8
print("  compressor name:",d[b+6:b+6+4], "depth",u16(b+10))
print("  width",u16(b+24+8-8+  0), )
# 正确: VisualSampleEntry 从 b 起: reserved 6, dri 2 => 8; predef2+res2+predef12=16 => 24; width@24, height@26
print("  width",u16(b+24),"height",u16(b+26))
print("  hres %.4f vres %.4f"%(u32(b+28)/65536,u32(b+32)/65536))
print("  frame_count",u16(b+36),"compressor",d[b+38:b+38+4].hex(),"depth",u16(b+42))
# avcC
q2=q+u32(q)
print("  child box after visual:", u32(q2), d[q2+4:q2+8])
print()
# avc1 SPS 解析分辨率
import re
print("== SPS 搜索 ==")
# 找 avcC
i=d.find(b'avcC')
print("avcC at",i)
if i>0:
    cfg=i-4
    print("avcC hex:",d[cfg:cfg+40].hex())
print()
# stts 视频轨
p=624
cnt=u32(p+12); q=p+16; tot=0; ents=[]
for k in range(cnt):
    c=u32(q); dd=u32(q+4); q+=8; ents.append((c,dd)); tot+=c
print("video stts entries=%d total=%d"%(cnt,tot))
print("first 5",ents[:5],"last 5",ents[-5:])
from collections import Counter
print("delta distribution",Counter(x[1] for x in ents))
print()
# 音频 stts
p=12903
cnt=u32(p+12); q=p+16; tot=0
for k in range(cnt):
    c=u32(q); dd=u32(q+4); q+=8; tot+=c
print("audio stts total samples",tot)
print()
# stsz
p=8224
print("video stsz sample_size",u32(p+16),"count",u32(p+20))
sizes=[]
q=p+20+4
for k in range(u32(p+20)):
    sizes.append(u32(q+4*k))
print("sum sizes",sum(sizes))
print("first 5 sizes",sizes[:5])
print("min,max",min(sizes),max(sizes))
print()
# stss
p=3880
cnt=u32(p+12); q=p+16
print("stss count",cnt,[u32(q+4*i) for i in range(cnt)])
print()
# elst
for (eo,tag) in ((256,'video elst'),(12584,'audio elst')):
    ver=d[eo+8]; c=u32(eo+12)
    print(tag,"ver",ver,"entries",c)
    q=eo+16
    for k in range(c):
        seg=u32(q); mt=u32(q+4); r=u32(q+8)
        print("   seg_dur=%d media_time=%d rate=%d (rate/65536=%.4f)"%(seg,mt,r,r/65536))
        q+=12
print()
# 各 box 偏移复核
for name,off in (("moov",32),("ftyp",0),("free",24034),("mdat",24042),("udta",23937),("meta",23945)):
    print(name,"offset",off,"size",u32(off),"len",u32(off+4))