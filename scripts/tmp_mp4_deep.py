# -*- coding: utf-8 -*-
"""检材10/1.mp4 深度分析：H264 NAL/SEI 扫描 + 音频轨结构 + 帧间隔分布"""
import struct
from collections import Counter
P=r"E:\检材\10\1.mp4"
d=open(P,'rb').read(); N=len(d)
def u32(o): return struct.unpack('>I',d[o:o+4])[0]
def u16(o): return struct.unpack('>H',d[o:o+2])[0]

# ---- 音频 sample entry ----
print("=== 音频 stsd (off 12777) ===")
p=12777+20
print("type=%s size=%d"%(d[p+4:p+8].decode(),u32(p)))
b=p+8   # AudioSampleEntry: reserved(6)+dri(2) 然后 version2(2) rev(2) vendor(4) ch(2) bits(2) compr(2) pack(2) sr(4)
print("  channels=%d sample_size=%d compression=%r sample_rate=%.3f"%(u16(b+8),u16(b+10),d[b+12:b+14],u32(b+16)/65536))
# mp4a 常见子盒 esds
q=p+u32(p)
print("  子盒: off=%d type=%s"%(q,d[q+4:q+8]))
# 找 esds 里的 AudioSpecificConfig
i=d.find(b'esds',12777,12903)
print("  esds at",i)
if i>0:
    # 粗略取 ASC
    j=d.find(b'\x40',i)  # AAC-LC 主型
    print("  esds hex:",d[i:i+60].hex())

# ---- 视频 mdat 扫描：NAL 类型 / SEI / 字符串 ----
print("\n=== mdat H264 扫描 ===")
mdat_off=24050
chunk=d[mdat_off:mdat_off+400000]
# 简单扫描起始码 000001 / 00000001，统计 NAL type
cnt=Counter(); sei_samples=[]; strings=set()
o=0; lim=len(chunk)
while o<lim-4:
    if chunk[o]==0 and chunk[o+1]==0 and chunk[o+2]==1:
        t=chunk[o+3]&0x1f
        cnt[t]+=1
        if t==6:  # SEI
            sei_samples.append((o,chunk[o+3:o+3+60].hex()))
        o+=3
    elif o<lim-5 and chunk[o]==0 and chunk[o+1]==0 and chunk[o+2]==0 and chunk[o+3]==1:
        t=chunk[o+4]&0x1f
        cnt[t]+=1
        if t==6: sei_samples.append((o,chunk[o+4:o+4+60].hex()))
        o+=4
    else:
        o+=1
print("NAL type 分布(前400KB):",dict(sorted(cnt.items())))
print("SEI 数量:",len(sei_samples))
for off,hx in sei_samples[:5]:
    print("  SEI@",off,hx)
# 可打印字符串
import re
strs=set(re.findall(rb'[\x20-\x7e]{8,}',d[mdat_off:]))
print("mdat 内可打印字符串(前20):",list(strs)[:20])

# ---- 帧间隔分布（1/600s 单位）----
p=624
cnte=u32(p+12); q=p+16; ents=[]
for k in range(cnte):
    c=u32(q); dd=u32(q+4); q+=8; ents.append((c,dd))
deltas=[]
for c,dd in ents: deltas += [dd]*c
print("\n=== 帧间隔 ===")
print("总帧数",len(deltas))
u600=Counter(x//32 for x in deltas)
print("以 1/600s 为单位的间隔分布:",dict(sorted(u600.items())))
print("最小/最大 tick:",min(deltas),max(deltas))
print("平均 tick=%.2f -> 平均帧率 %.4f fps"%(sum(deltas)/len(deltas), 19200/(sum(deltas)/len(deltas))))

# ---- 音频帧大小 ----
p=18291
cnta=u32(p+20)
asizes=[u32(p+24+4*k) for k in range(cnta)]
print("\n=== 音频 ===")
print("样本数=%d 总字节=%d 码率=%.1f kbps"%(cnta,sum(asizes),sum(asizes)*8/(884744/44100)/1000))
print("帧大小分布:",Counter(asizes).most_common(8))

# ---- 视频码率 ----
print("\n=== 码率核对 ===")
vbytes=sum(asizes)*0  # placeholder
p=8224
vcount=u32(p+16)
vsizes=[u32(p+24+4*k) for k in range(vcount)]
print("视频样本数=%d 总字节=%d"%(vcount,sum(vsizes)))
print("视频码率 = %d*8/20.120/1000 = %.1f kbps"%(sum(vsizes),sum(vsizes)*8/20.120/1000))
print("整体码率 = %d*8/20.120/1000 = %.1f kbps"%(N,N*8/20.120/1000))