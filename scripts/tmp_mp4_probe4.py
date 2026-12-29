# -*- coding: utf-8 -*-
import struct
from collections import Counter
P=r"E:\检材\10\1.mp4"
d=open(P,'rb').read(); N=len(d)
def u32(o): return struct.unpack('>I',d[o:o+4])[0]
def u16(o): return struct.unpack('>H',d[o:o+2])[0]

i=d.find(b'avcC'); cfg=i-4
print("avcC box off",cfg,"size",u32(cfg),"hex",d[cfg:cfg+u32(cfg)].hex())
q=cfg+8+6
ln=u16(q); sps=d[q+2:q+2+ln]
print("SPS len",ln)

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

b=unesc(sps[1:])
br=BR(b)
profile=br.u(8); level=br.u(8); sps_id=br.ue()
print("profile_idc=%d level_idc=%d sps_id=%d"%(profile,level,sps_id))
if profile in (100,110,122,244,44,83,86,118,128,138,139,134,135):
    csp=br.ue()
    if csp==3: br.u(1)
    br.ue(); br.u(1)
max_ref=br.ue()
if max_ref==0: br.ue()
br.u(1)
gap=br.ue()
while gap>0:
    br.u(32) if gap>31 else br.u(gap)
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
if ext:
    nc=br.ue()
    for _ in range(nc):
        br.u(1)
mbs=br.ue(); fs=br.ue()
cfp=br.u(1)
if not cfp:
    for _ in range(8): br.se()
bmbs=(mbs+1)*16; bfs=(fs+1)*16
fmo=br.u(1)
crop_l=br.se() if br.u(1) else 0
crop_r=br.se() if br.u(1) else 0
crop_t=br.se() if br.u(1) else 0
crop_b=br.se() if br.u(1) else 0
print("mb数 %dx%d -> coded %dx%d"%(mbs,fs,bmbs,bfs))
print("crop L/R/T/B (units of 2 px) = %d %d %d %d"%(crop_l,crop_r,crop_t,crop_b))
print("显示分辨率 = %d x %d"%(bmbs-2*crop_l-2*crop_r, bfs-2*crop_t-2*crop_b))
if br.u(1):
    print(" frame_mbs_only=0 (存在场编码/PAFF)")
    dmo=br.u(1)
else:
    print(" frame_mbs_only=1")
print("剩余 bit 位",br.p)

print()
o=445+20
print("stsd sample entry off",o,"size",u32(o),"type",d[o+4:o+8])
b2=o+8
print("  tkhd/stsd 声明 width=%d height=%d  hres=%.2f vres=%.2f depth=%d"%(u16(b2+24),u16(b2+26),u32(b2+28)/65536,u32(b2+32)/65536,u16(b2+42)))

print()
for tag,p in (("video",624),("audio",12903)):
    cnt=u32(p+12); q=p+16; tot=0; ents=[]
    for k in range(cnt):
        c=u32(q); dd=u32(q+4); q+=8; ents.append((c,dd)); tot+=c
    print("%s stts entries=%d 总样本数=%d delta分布=%s"%(tag,cnt,tot,Counter(x[1] for x in ents)))
    if tag=="video":
        vd=sum(c*dd for c,dd in ents)
        print("   视频总时长 %d/19200 = %.9f s"%(vd,vd/19200))
        print("   前3",ents[:3],"后3",ents[-3:])

p=8224
cnt=u32(p+20); sizes=[u32(p+24+4*k) for k in range(cnt)]
print()
print("video stsz sample_size=%d count=%d 总字节=%d min=%d max=%d"%(u32(p+16),cnt,sum(sizes),min(sizes),max(sizes)))
print("  前5",sizes[:5])

p=10360
cnt=u32(p+12)
offs=[u32(p+16+4*i) for i in range(cnt)]
print("stco count=%d 首=%s 末=%s"%(cnt,offs[:5],offs[-3:]))
print("  mdat 头 %d, 数据 %d..%d"%(24042,24050,N))

p=3880
cnt=u32(p+12)
print("stss 关键帧数=%d 列表=%s"%(cnt,[u32(p+16+4*i) for i in range(cnt)]))

p=3936
cnt=u32(p+12); q=p+16; ents=[]
for k in range(cnt):
    c=u32(q); o2=u32(q+4); q+=8; ents.append((c,o2))
print("ctts entries=%d 前5=%s 后3=%s"%(cnt,ents[:5],ents[-3:]))

print()
for name,p in (("mvhd",40),("mdhd_video",292),("mdhd_audio",12632)):
    if name=="mvhd":
        ts=u32(p+24); dur=u32(p+28)
    else:
        ts=u32(p+20); dur=u32(p+24)
    print("%s timescale=%d duration=%d -> %.9f s"%(name,ts,dur,dur/ts))

print()
for tag,eo in (("video elst",256),("audio elst",12584)):
    c=u32(eo+12); q=eo+16
    print(tag,"entries",c)
    for k in range(c):
        print("   seg_dur=%d media_time=%d rate=%d"%(u32(q),u32(q+4),u32(q+8)))
        q+=12

print()
p=12777
o=p+20
b3=o+8
print("audio stsd type=%s channels=%d bits=%d samplerate=%.3f"%(d[o+4:o+8],u16(b3+16),u16(b3+18),u32(b3+24)/65536))
print("audio stsz count",u32(18291+20))

# 音频 stsz
p=18291
cnt=u32(p+20)
asizes=[u32(p+24+4*k) for k in range(cnt)]
print("audio stsz count=%d 总字节=%d"%(cnt,sum(asizes)))