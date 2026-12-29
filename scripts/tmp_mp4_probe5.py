# -*- coding: utf-8 -*-
import struct
from collections import Counter
P=r"E:\检材\10\1.mp4"
d=open(P,'rb').read(); N=len(d)
def u32(o): return struct.unpack('>I',d[o:o+4])[0]
def u16(o): return struct.unpack('>H',d[o:o+2])[0]

# ===== 重新精确解析 stsd / avc1 =====
print("=== stsd (video) off 445 ===")
print("bytes:", d[445:445+179].hex())
o=445+8+4+4
print("entry_count =",u32(445+12))
o=445+20
print("avc1 size=%d type=%s"%(u32(o), d[o+4:o+8]))
b=o+8   # 指向 reserved(6)+dri(2) 之后
# VisualSampleEntry 布局: 8(reserved+dri) 后: pre_defined(2) reserved(2) pre_defined(12) width(2) height(2)...
# 即 width 在 b+8+16 = b+24
print("  width=%d height=%d"%(u16(b+24), u16(b+26)))
print("  hres=%.4f vres=%.4f"%(u32(b+28)/65536, u32(b+32)/65536))
print("  reserved=%d frame_count=%d"%(u32(b+36), u16(b+40)))
print("  compressor=%r depth=%d"%(d[b+42:b+46], u16(b+46)))
print("  box_end=%d  (stsd end=%d)"%(o+u32(o), 445+179))
# 子盒
q=o+u32(o)
print("  子盒 off=%d size=%d type=%s"%(q,u32(q),d[q+4:q+8]))

print()
print("=== avcC 逐字段 ===")
cfg=547
print("size=%d type=%s"%(u32(cfg),d[cfg+4:cfg+8]))
p=cfg+8
print(" configurationVersion=%d"%(d[p]))
print(" AVCProfileIndication=%d (77=Main)"%(d[p+1]))
print(" profile_compat=%s"%d[p+2:p+3].hex())
print(" AVCLevelIndication=%d (0x1f=31 -> level 3.1)"%(d[p+3]))
print(" lengthSizeMinusOne+1 =", (d[p+4]&3)+1)
print(" numOfSPS =", d[p+5]&31)
q=p+6
slen=u16(q); sps=d[q+2:q+2+slen]
print(" SPS len=%d hex=%s"%(slen, sps.hex()))
print("  -> 0x67 0x4D 0x00 0x1F : nal=0x67(main), profile_idc=0x4D(77 Main), level_idc=0x1F(31 -> 3.1)")
print("  -> 0x%02x 0x%02x 0x%02x 0x%02x"%(sps[0],sps[1],sps[2],sps[3]))

print()
print("=== 帧数与时长交叉验证 ===")
# 视频 stts
p=624
cnt=u32(p+12); q=p+16; tot=0; ent=[]
for k in range(cnt):
    c=u32(q); dd=u32(q+4); q+=8; ent.append((c,dd)); tot+=c
print("视频 stts: entries=%d 样本(帧)总数=%d"%(cnt,tot))
# 视频 stsz
p=8224
print("视频 stsz: 样本数=%d 采样大小字段=%d"%(u32(p+20),u32(p+16)))
# 视频 stco
p=10360
print("视频 stco: chunk 数=%d"%u32(p+12))
# stsc
p=8184
cnt=u32(p+12); q=p+16
sc=[]
for k in range(cnt):
    first=u32(q); spc=u32(q+4); idx=u32(q+8); q+=12
    sc.append((first,spc,idx))
print("视频 stsc entries=%d 前3=%s"%(cnt,sc[:3]))
# 由 stsc 推 sample 数
tot2=0
for i,(first,spc,idx) in enumerate(sc):
    nxt = sc[i+1][0] if i+1<len(sc) else u32(10360+12)+1
    chunks = nxt-first
    tot2 += chunks*spc
print("由 stsc+stco 推得视频 sample 数 = %d"%tot2)
print()
# elst 应用后时长
print("视频 elst: seg_dur=20120, media_time=2720 (timescale 19200)")
print("  应用 edit list 后视频呈现时长 = 20120/19200 = %.9f s"%(20120/19200))
print("  未应用 elst 的轨道时长 = 386304/19200 = %.9f s"%(386304/19200))
print("  首帧 ctts offset = 2720  (与 media_time 一致 -> 前置偏移)")
print()
print("音频 elst: seg_dur=101 media_time=-1(空) ; seg_dur=20063 media_time=0")
print("  音频呈现时长 = (101+20063)/19200? 音频 timescale=44100")
print("  音频 elst 若按 movie timescale 20165 计: (101+20063)/20165 = %.9f s"%(20164/20165))
print("  音频轨道时长 = 884744/44100 = %.9f s"%(884744/44100))
print()
print("mvhd: timescale=20165 duration=65536 -> %.9f s"%(65536/20165))
print("   (mvhd 的 timescale/duration 与 trak 不一致，是 ffmpeg 常见的占位/异常写法)")
print()
# 音频样本数
p=18291
print("音频 stsz 样本数=%d"%u32(p+20))
p=12903
cnt=u32(p+12); q=p+16; tot=0; ent=[]
for k in range(cnt):
    c=u32(q); dd=u32(q+4); q+=8; ent.append((c,dd)); tot+=c
print("音频 stts entries=%d 样本总数=%d %s"%(cnt,tot,ent))
print("   音频总时长 = %d/44100 = %.9f s"%(884744,884744/44100))