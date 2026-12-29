# -*- coding: utf-8 -*-
import struct
from collections import Counter
P=r"E:\检材\10\1.mp4"
d=open(P,'rb').read(); N=len(d)
def u32(o): return struct.unpack('>I',d[o:o+4])[0]
def u16(o): return struct.unpack('>H',d[o:o+2])[0]
def u64(o): return struct.unpack('>Q',d[o:o+8])[0]

# ---- avcC / SPS ----
i=d.find(b'avcC'); cfg=i-4
print("avcC box off",cfg,"size",u32(cfg))
print("avcC hex",d[cfg:cfg+u32(cfg)].hex())
num_sps=d[cfg+8+5]
print("num SPS",num_sps)
q=cfg+8+6
ln=u16(q); q+=2
sps=d[q:q+ln]
print("SPS len",ln,sps.hex())

def unesc(b):
    out=bytearray(); k=0
    while k<len(b):
        if b[k:k+3]==b'\x00\x00\x03': k+=3; out.append(0)
        else: out.append(b[k]); k+=1
    return bytes(out)

class BR:
    def __init__(s,b): s.b=b; s.p=0
    def u(s,n):
        v=0
        for _ in range(n):
            v=(v<<1)|((s.b[s.p>>3]>>(7-(s.p&7)))&1); s.p+=1
        return v
    def ue(s):
        z=0
        while s.u(1)==0: z+=1
        return (1<<z)-1+s.u(z)
    def se(s):
        k=s.ue()
        return (k+1)//2 if k%2 else -(k//2)

r=BR(unesc(sps[1:]))
prof=r.u(8); lvl=r.u(8); rid=r.u(6)+1; rest=r.u(5); lcam=r.u(1)
if prof in (78,83,86,88,100,110,118,128,138,139,134,135):
    csp=r.ue()
    if csp==3: r.u(1)
    r.ue()
    r.u(csp in (3,6)?0:0) if False else None
    r.u(1) if False else None
print("profile_idc",prof,"level_idc",lvl,"chroma",lcam)

# 重新按标准解析
def parse_sps(sps):
    b=unesc(sps[1:])
    br=BR(b)
    profile=br.u(8); level=br.u(8); sps_id=br.ue()
    if profile in (100,110,122,244,44,83,86,118,128,138,139,134,135):
        csp=br.ue()
        if csp==3: br.u(1)
        br.ue(); br.u(1)
    max_num_ref=br.ue()
    if max_num_ref==0: br.ue()
    br.u(1)
    gap=br.ue()
    if gap:
        while gap>0:
            if gap>31: br.u(32)
            else: br.u(gap)
            gap-=1
    br.ue()
    if profile in (100,110,122,244,44,83,86,118,128,138,139,134,135):
        if br.u(1):
            n=br.ue()
            for _ in range(8):
                if n: br.se()
                n-=1
    br.u(1)
    br.ue(); br.ue()
    ext=br.u(1)
    sc=0
    if ext:
        nc=br.ue()
        sc+=1
        for _ in range(nc):
            br.u(1); sc+=1
    mbs=br.ue()
    fs=br.ue()
    cfp=br.u(1)
    if not cfp:
        for _ in range(8): br.se()
    bmbs=(mbs+1)*16
    bfs=(fs+1)*16
    w=bmbs-2*(br.se() if br.u(1) else 0)
    h=bfs-2*(br.se() if br.u(1) else 0)
    if br.u(1):
        ao=br.u(1)
        if ao:
            rat=[1,12,10,16,40,24,20,32,80,15,4,3,2][br.u(4)]
            num=[1,1,1,1,1,1,4,3,2,1,1,1,1,1,255,255][br.u(4)] if False else None
            # 简化：只输出标志
        print("   frame_mbs_only=0 (interlaced)")
    else:
        print("   frame_mbs_only=1")
    return w,h,bmbs,bfs
w,h,bmbs,bfs=parse_sps(sps)
print("SPS coded %dx%d  crop-> %dx%d"%(bmbs,bfs,w,h))

# ---- stsd avc1 尺寸 ----
print()
print("avc1 box off 469? ->", d[453:461].hex())
o=445+20
print("sample entry off",o,"size",u32(o),"type",d[o+4:o+8])
b=o+8
print("  width",u16(b+24),"height",u16(b+26),"hres",u32(b+28)/65536,"vres",u32(b+32)/65536,"depth",u16(b+42))

# ---- stts 视频 ----
print()
for tag,p in (("video stts",624),("audio stts",12903)):
    cnt=u32(p+12); q=p+16; tot=0; ents=[]
    for k in range(cnt):
        c=u32(q); dd=u32(q+4); q+=8; ents.append((c,dd)); tot+=c
    print("%s entries=%d total_samples=%d"%(tag,cnt,tot))
    print("   delta分布",Counter(x[1] for x in ents))
    print("   前5",ents[:5]," 后3",ents[-3:])
    if tag=="video stts":
        vdur=sum(c*dd for c,dd in ents)
        print("   总时长 %d ticks, mdhd timescale 19200 -> %.9f s"%(vdur,vdur/19200))

# ---- stsz ----
p=8224
ssz=u32(p+16); cnt=u32(p+20)
sizes=[u32(p+24+4*k) for k in range(cnt)]
print()
print("video stsz sample_size=%d count=%d sum=%d"%(ssz,cnt,sum(sizes)))
print("  min",min(sizes),"max",max(sizes),"首5",sizes[:5])

# ---- stco ----
p=10360
cnt=u32(p+12)
offs=[u32(p+16+4*i) for i in range(cnt)]
print("stco count=%d first=%s last=%s"%(cnt,offs[:5],offs[-3:]))
print("  mdat 数据区 %d .. %d ; 首块偏移=%d (相对 mdat 内 %d)"%(24042+8,N,offs[0],offs[0]-24050))

# ---- stss ----
p=3880
cnt=u32(p+12)
print("stss(I帧)count=",cnt,[u32(p+16+4*i) for i in range(cnt)])

# ---- ctts ----
p=3936
cnt=u32(p+12); q=p+16; ents=[]
for k in range(cnt):
    c=u32(q); o2=u32(q+4); q+=8; ents.append((c,o2))
print("ctts entries=",cnt,"首5",ents[:5],"后3",ents[-3:])

# ---- mdhd/mvhd ----
for name,p in (("mvhd",40),("mdhd_v",292),("mdhd_a",12632)):
    ver=d[p+8]
    if name=="mvhd":
        ts=u32(p+24); dur=u32(p+28)
    elif ver==0:
        ts=u32(p+20); dur=u32(p+24)
    print("%s ver=%d timescale=%d duration=%d -> %.9f s"%(name,ver,ts,dur,dur/ts))

# ---- elst ----
print()
for tag,eo in (("video elst",256),("audio elst",12584)):
    c=u32(eo+12); q=eo+16
    print(tag,"entries",c)
    for k in range(c):
        seg=u32(q); mt=u32(q+4); rt=u32(q+8)
        print("   seg_dur=%d media_time=%d rate=%d"%(seg,mt,rt))
        q+=12

# ---- 音频 stsd ----
print()
p=12777
print("audio stsd count",u32(p+12))
o=p+20
print("  type",d[o+4:o+8],"channels",u16(o+8+16-8+8-8+8) if False else None)
b=o+8
print("  channels",u16(b+16),"bits",u16(b+18),"samplerate %.3f"%(u32(b+24)/65536))