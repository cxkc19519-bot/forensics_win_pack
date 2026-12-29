#!/usr/bin/env python3
"""
100% generic offline PCAP / PCAPNG / archive / disk-image network traffic pre-analyzer.
Usage:
  python pcap_summary.py --input <pcap|dir|zip|rar|E01> --out <out_dir>
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

def _find_tool(name, win_default, mac_default):
    hit = shutil.which(name)
    if hit:
        return hit
    for cand in (win_default, mac_default):
        if Path(cand).exists():
            return cand
    return name

def _find_7z() -> str:
    for cand in ("7z", "7zz", "7za", r"C:\Program Files\7-Zip\7z.exe", "/opt/homebrew/bin/7z", "/opt/homebrew/bin/7zz"):
        hit = shutil.which(cand) or (cand if Path(cand).exists() else "")
        if hit:
            return hit
    return ""


def _find_tsk_dir() -> Path:
    mmls_hit = shutil.which("mmls")
    if mmls_hit:
        return Path(mmls_hit).parent
    if os.name == "nt":
        for cand in (Path(r"C:\Program Files\Sleuth Kit\bin"), Path(r"C:\TSK\bin")):
            if (cand / "mmls.exe").exists():
                return cand
        for base in (Path(r"F:\forensics_tools\sleuthkit"), Path(r"D:\forensics_tools\sleuthkit"), Path(r"C:\forensics_tools\sleuthkit")):
            if base.is_dir():
                for hit in sorted(base.rglob("mmls.exe")):
                    return hit.parent
    return Path.home() / "Applications/TSK-4.15.0/bin"


TSHARK = _find_tool("tshark", r"C:\Program Files\Wireshark\tshark.exe", "/Applications/Wireshark.app/Contents/MacOS/tshark")
CAPINFOS = _find_tool("capinfos", r"C:\Program Files\Wireshark\capinfos.exe", "/Applications/Wireshark.app/Contents/MacOS/capinfos")
BSDTAR = shutil.which("bsdtar") or (r"C:\Windows\System32\tar.exe" if os.name == "nt" else "/opt/homebrew/opt/libarchive/bin/bsdtar")
TSK = _find_tsk_dir()
PCAP_EXTS = {".pcap", ".pcapng", ".cap"}


def run_cmd(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return res.returncode, res.stdout or "", res.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT>{timeout}s"
    except Exception as e:
        return -1, "", str(e)


def extract_archive(arc: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    suf = arc.suffix.lower()
    zbin = _find_7z()
    if suf == ".rar":
        if Path(BSDTAR).exists():
            run_cmd([BSDTAR, "-xf", str(arc), "-C", str(dest)], timeout=300)
        elif zbin:
            run_cmd([zbin, "x", "-y", f"-o{dest}", str(arc)], timeout=300)
    elif suf in {".zip", ".7z", ".gz", ".tar", ".tgz"}:
        if zbin:
            run_cmd([zbin, "x", "-y", f"-o{dest}", str(arc)], timeout=300)
        elif suf == ".zip":
            import zipfile
            try:
                with zipfile.ZipFile(arc) as zf:
                    zf.extractall(dest)
            except Exception:
                pass
        elif suf in {".tar", ".tgz", ".gz"}:
            run_cmd(["tar", "-xf", str(arc), "-C", str(dest)], timeout=300)
        # If tar inside gz
        for tarf in list(dest.glob("*.tar")):
            run_cmd(["tar", "-xf", str(tarf), "-C", str(dest)], timeout=300)


def extract_pcaps_from_disk_image(img: Path, out_dir: Path) -> list[Path]:
    """Use TSK mmls + fls + icat to locate and extract any .pcap/.pcapng/.cap files inside a disk image."""
    pcaps_dir = out_dir / "pcaps_from_img"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    found: list[Path] = []

    _, mmls_out, _ = run_cmd([str(TSK / "mmls"), str(img)], timeout=30)
    offsets: list[str] = []
    for line in mmls_out.splitlines():
        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+\d+\s+(\d+)\s+(.+)$", line)
        if m:
            start, length, desc = m.group(1), int(m.group(2)), m.group(3).lower()
            if length > 2048 and not any(k in desc for k in ("unallocated", "primary table", "safety table", "efi system")):
                offsets.append(start)
    if not offsets:
        offsets = ["0"]

    need_docker = False
    for off in offsets:
        fls_cmd = [str(TSK / "fls"), "-r", "-p"]
        if off != "0":
            fls_cmd += ["-o", off]
        fls_cmd.append(str(img))
        rc, fls_out, _ = run_cmd(fls_cmd, timeout=180)
        if not fls_out.strip():
            need_docker = True
            continue
        manifest_path = out_dir / f"MANIFEST_{img.stem}_o{off}.txt"
        manifest_path.write_text(fls_out, encoding="utf-8", errors="replace")

        for line in fls_out.splitlines():
            # e.g. r/r 12345: path/to/capture.pcapng
            m = re.match(r"^[a-z\-/]+\s+\*?\s*(\d+(?:-\d+-\d+)?):\s+(.+)$", line.strip())
            if not m:
                continue
            inode, fpath = m.group(1), m.group(2).strip()
            low = fpath.lower()
            if any(low.endswith(ext) for ext in PCAP_EXTS) or ".pcap" in low:
                safe_name = f"o{off}_{inode}_{Path(fpath).name}"
                dst = pcaps_dir / safe_name
                if not dst.exists() or dst.stat().st_size == 0:
                    icat_cmd = [str(TSK / "icat")]
                    if off != "0":
                        icat_cmd += ["-o", off]
                    icat_cmd += [str(img), inode]
                    try:
                        with dst.open("wb") as wf:
                            subprocess.run(icat_cmd, stdout=wf, stderr=subprocess.DEVNULL, timeout=180, check=False)
                    except Exception:
                        pass
                if dst.exists() and dst.stat().st_size > 24:
                    found.append(dst)

    # Generic fallback: use forensics-linux:offline to mount LVM/XFS/unsupported partitions read-only and extract pcaps + manifests
    docker_bin = "/Users/haomyang/.docker/bin/docker" if Path("/Users/haomyang/.docker/bin/docker").exists() else (shutil.which("docker") or "")
    if need_docker and docker_bin and os.name != "nt":
        dscript = r"""
set -u
IMG="$1"
mkdir -p /mnt/ewf /mnt/vol /out/pcaps_from_img
LOOP=""; EWF=0
cleanup(){ umount /mnt/vol 2>/dev/null||true; vgchange -an >/dev/null 2>&1||true; [ -n "$LOOP" ] && { kpartx -dv "$LOOP" >/dev/null 2>&1||true; losetup -d "$LOOP" 2>/dev/null||true; }; [ "$EWF" -eq 1 ] && umount /mnt/ewf 2>/dev/null||true; }
trap cleanup EXIT
case "${IMG,,}" in *.e01) ewfmount "/evi/$IMG" /mnt/ewf || exit 2; EWF=1; SRC="/mnt/ewf/ewf1";; *) SRC="/evi/$IMG";; esac
LOOP=$(losetup -f --show -r "$SRC") || exit 3
kpartx -avs "$LOOP" >/dev/null 2>&1 || true; dmsetup mknodes >/dev/null 2>&1 || true
pvscan --cache >/dev/null 2>&1 || true; vgchange -ay >/dev/null 2>&1 || true; dmsetup mknodes >/dev/null 2>&1 || true; vgscan --mknodes >/dev/null 2>&1 || true
DEVS="$(lvs --noheadings -o lv_path 2>/dev/null | awk '{$1=$1};1' | grep -vi swap || true)"
LB=$(basename "$LOOP")
for p in /dev/mapper/${LB}p*; do [ -e "$p" ] && DEVS="$DEVS $p"; done
for DEV in $DEVS; do
  FS=$(blkid -o value -s TYPE "$DEV" 2>/dev/null || true)
  case "$FS" in ext2|ext3|ext4|xfs|btrfs|vfat|ntfs|squashfs|f2fs) ;; *) continue ;; esac
  TAG=$(echo "$DEV" | sed 's|/|_|g; s|^_||')
  umount /mnt/vol 2>/dev/null || true
  if mount -o ro,norecovery "$DEV" /mnt/vol 2>/dev/null || mount -o ro,noload "$DEV" /mnt/vol 2>/dev/null || mount -o ro "$DEV" /mnt/vol 2>/dev/null; then
    find /mnt/vol -xdev -maxdepth 8 -printf '%y %s %P\n' 2>/dev/null | head -n 60000 > "/out/MANIFEST_docker_${TAG}.txt"
    find /mnt/vol -xdev -type f \( -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' \) -size +24c -size -500M 2>/dev/null | while read -r pf; do
      bn=$(basename "$pf")
      cp -f "$pf" "/out/pcaps_from_img/${TAG}_${bn}" 2>/dev/null || true
    done
    umount /mnt/vol 2>/dev/null || true
  fi
done
"""
        run_cmd([
            docker_bin, "run", "--rm", "--privileged",
            "-v", f"{img.parent}:/evi:ro",
            "-v", f"{out_dir}:/out",
            "forensics-linux:offline", "bash", "-c", dscript, "--", img.name,
        ], timeout=240)
        for p in sorted(pcaps_dir.glob("*")):
            if p.is_file() and p.stat().st_size > 24 and p not in found:
                found.append(p)
    return found


def is_pcap_file(p: Path) -> bool:
    if p.suffix.lower() in PCAP_EXTS:
        return True
    try:
        hdr = p.read_bytes()[:4]
        return hdr in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
    except Exception:
        return False


def discover_pcaps(inp: Path, out_dir: Path) -> tuple[list[Path], list[Path]]:
    """Return (pcap_files, disk_images_found)."""
    pcaps: list[Path] = []
    imgs: list[Path] = []

    def scan_dir(d: Path):
        for p in sorted(d.rglob("*")):
            if not p.is_file() or p.stat().st_size == 0:
                continue
            if p.name.startswith("._"):
                continue
            suf = p.suffix.lower()
            if suf in {".e01", ".001", ".raw", ".dd", ".img", ".vmdk"} and p.stat().st_size > 1024 * 1024:
                imgs.append(p)
            elif is_pcap_file(p):
                pcaps.append(p)

    if inp.is_file():
        suf = inp.suffix.lower()
        if suf in {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}:
            unpacked = out_dir / "unpacked"
            if not unpacked.exists() or not any(unpacked.iterdir()):
                extract_archive(inp, unpacked)
            scan_dir(unpacked)
        elif suf in {".e01", ".001", ".raw", ".dd", ".img"}:
            imgs.append(inp)
        elif is_pcap_file(inp):
            pcaps.append(inp)
    elif inp.is_dir():
        scan_dir(inp)

    for img in imgs:
        extracted = extract_pcaps_from_disk_image(img, out_dir)
        pcaps.extend(extracted)

    # Deduplicate by resolved path
    seen = set()
    uniq_pcaps = []
    for p in pcaps:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            uniq_pcaps.append(p)
    return uniq_pcaps, imgs


def _dechunk_http(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = data[pos:crlf].split(b";", 1)[0].strip()
        try:
            sz = int(size_line, 16)
        except ValueError:
            break
        if sz == 0:
            break
        start = crlf + 2
        end = start + sz
        if end > n:
            out.extend(data[start:])
            break
        out.extend(data[start:end])
        pos = end + 2
    return bytes(out)


def _decode_http_body(body: bytes, hdr_low: str) -> tuple[bytes, str]:
    import gzip
    import zlib

    raw = body
    notes: list[str] = []
    if "transfer-encoding: chunked" in hdr_low:
        raw = _dechunk_http(raw)
        notes.append("dechunk")
    if "content-encoding: gzip" in hdr_low or raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
            notes.append("gunzip")
        except Exception:
            pass
    elif "content-encoding: deflate" in hdr_low:
        try:
            raw = zlib.decompress(raw)
            notes.append("inflate")
        except Exception:
            try:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                notes.append("inflate")
            except Exception:
                pass
    return raw, "+".join(notes)


def _extract_http_objects_dpkt(pcap: Path, out_dir: Path, max_saved: int = 120) -> tuple[list[str], str]:
    """
    Pure-Python TCP stream reassembly & HTTP response extraction (handles chunked + gzip).
    Deduplicates identical responses, records status/decoded_len baseline distribution,
    saves non-empty unique HTTP payloads under work/ext/http_objects/<stem>/, and runs cs_beacon_parse.py.
    """
    lines: list[str] = []
    cs_out_text = ""
    try:
        import dpkt
        import hashlib
        import socket as _sock
        from collections import defaultdict
    except Exception as e:
        return [f"[WARN] dpkt HTTP extractor unavailable: {e}"], ""

    obj_dir = out_dir / "http_objects" / pcap.stem
    obj_dir.mkdir(parents=True, exist_ok=True)

    # Track HTTP server streams and first request lines per reverse flow
    req_lines: dict[tuple[str, int, str, int], str] = {}
    resp_streams: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)
    stream_bytes: Counter = Counter()
    max_stream_bytes = 25 * 1024 * 1024

    try:
        with pcap.open("rb") as f:
            head = f.read(4)
            f.seek(0)
            reader = dpkt.pcapng.Reader(f) if head == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
            for _, buf in reader:
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                    if not isinstance(ip, dpkt.ip.IP):
                        continue
                    tcp = ip.data
                    if not isinstance(tcp, dpkt.tcp.TCP) or not tcp.data:
                        continue
                    data = bytes(tcp.data)
                    src = _sock.inet_ntoa(ip.src)
                    dst = _sock.inet_ntoa(ip.dst)
                    key = (src, tcp.sport, dst, tcp.dport)
                    rev = (dst, tcp.dport, src, tcp.sport)
                    if data.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ")):
                        first = data.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
                        host_m = re.search(rb"\r\nHost:\s*([^\r\n]+)", data[:1024], re.I)
                        host = host_m.group(1).decode("utf-8", errors="replace") if host_m else ""
                        req_lines[rev] = f"{first} | Host={host}"
                    elif key in resp_streams or data.startswith(b"HTTP/1."):
                        if stream_bytes[key] < max_stream_bytes:
                            resp_streams[key].append((tcp.seq, data))
                            stream_bytes[key] += len(data)
                except Exception:
                    continue
    except Exception as e:
        return [f"[WARN] dpkt stream read failed: {e}"], ""

    if not resp_streams:
        return [], ""

    resp_stats: Counter = Counter()
    seen_hashes: set[str] = set()
    tsv_rows: list[str] = ["src\tdst\tstatus\traw_len\tdecoded_len\tcontent_type\tdecode\tsaved_file\treq_hint\tpreview"]
    saved_count = 0

    for (src, sport, dst, dport), segs in resp_streams.items():
        dedup: dict[int, bytes] = {}
        for seq, d in segs:
            if seq not in dedup or len(d) > len(dedup[seq]):
                dedup[seq] = d
        blob = b"".join(dedup[s] for s in sorted(dedup))
        parts = blob.split(b"HTTP/1.")
        req_hint = req_lines.get((src, sport, dst, dport), "")
        for part in parts[1:]:
            sep = part.find(b"\r\n\r\n")
            if sep == -1:
                continue
            hdr_bytes = part[:sep]
            hdr_txt = hdr_bytes.decode("utf-8", errors="replace")
            hdr_low = hdr_txt.lower()
            first_line = hdr_txt.splitlines()[0] if hdr_txt else ""
            status = first_line.split()[1] if len(first_line.split()) >= 2 else "?"
            raw_body = part[sep + 4:]
            cl_m = re.search(r"content-length:\s*(\d+)", hdr_low)
            if cl_m and "transfer-encoding: chunked" not in hdr_low:
                cl = int(cl_m.group(1))
                if cl <= len(raw_body):
                    raw_body = raw_body[:cl]
            ct_m = re.search(r"content-type:\s*([^\r\n;]+)", hdr_low)
            ctype = ct_m.group(1).strip() if ct_m else ""
            decoded, dec_note = _decode_http_body(raw_body, hdr_low)
            resp_stats[(status, len(decoded))] += 1

            h = hashlib.sha256(decoded).hexdigest()[:12]
            saved_name = ""
            if len(decoded) > 0 and h not in seen_hashes and saved_count < max_saved:
                seen_hashes.add(h)
                ext = ".bin"
                if "html" in ctype or b"<html" in decoded[:200].lower():
                    ext = ".html"
                elif "json" in ctype:
                    ext = ".json"
                elif "javascript" in ctype:
                    ext = ".js"
                elif decoded[:2] == b"MZ":
                    ext = ".exe"
                elif decoded[:4] == b"\x7fELF":
                    ext = ".elf"
                elif "text/" in ctype:
                    ext = ".txt"
                safe_src = src.replace(".", "_")
                saved_name = f"obj_{saved_count:03d}_{safe_src}_{sport}_s{status}_{len(decoded)}B_{h}{ext}"
                try:
                    (obj_dir / saved_name).write_bytes(decoded)
                    saved_count += 1
                except Exception:
                    saved_name = ""
            elif len(decoded) > 0:
                saved_name = f"(dup:{h})"

            if len(tsv_rows) <= 300 or (len(decoded) > 0 and not saved_name.startswith("(dup:")):
                prev = decoded[:120].replace(b"\r", b" ").replace(b"\n", b" ").replace(b"\t", b" ").decode("utf-8", errors="replace")
                tsv_rows.append(f"{src}:{sport}\t{dst}:{dport}\t{status}\t{len(raw_body)}\t{len(decoded)}\t{ctype}\t{dec_note}\t{saved_name}\t{req_hint}\t{prev}")

    if resp_stats:
        lines.append(f"--- HTTP Response Baseline (status, decoded_body_len) Top 20 ---")
        for (st, dlen), cnt in resp_stats.most_common(20):
            lines.append(f"  [{cnt:6d}x] HTTP {st} | decoded_len={dlen} B")

    tsv_path = out_dir / f"http_objects_{pcap.stem}.tsv"
    tsv_path.write_text("\n".join(tsv_rows), encoding="utf-8")
    lines.append(f"--- Reassembled HTTP Objects ({saved_count} unique non-empty saved to http_objects/{pcap.stem}/; index: {tsv_path.name}) ---")

    if saved_count > 0:
        cs_script = Path(__file__).resolve().parent / "cs_beacon_parse.py"
        if cs_script.exists():
            _, cs_out, _ = run_cmd([sys.executable, str(cs_script), "--input", str(obj_dir)], timeout=45)
            if "[HIT]" in cs_out:
                cs_out_text = cs_out.strip()
    return lines, cs_out_text


def analyze_pcap(pcap: Path, out_dir: Path) -> str:
    lines: list[str] = [f"================ PCAP: {pcap.name} ({pcap.stat().st_size:,} B) ================", f"Path: {pcap}"]

    if Path(CAPINFOS).exists():
        _, ci, _ = run_cmd([CAPINFOS, "-c", "-a", "-e", "-u", "-y", str(pcap)], timeout=60)
        if ci.strip():
            lines.append("--- Capinfos ---")
            lines.append(ci.strip())

    if not Path(TSHARK).exists():
        lines.append("[NOTE] tshark not found; using pure-Python dpkt fallback summary + HTTP stream reassembly")
        try:
            import dpkt
            import socket as _sock
            pkt_cnt = 0
            proto_cnt: Counter = Counter()
            tcp_conv: Counter = Counter()
            udp_conv: Counter = Counter()
            http_reqs: list[str] = []
            dns_q: Counter = Counter()
            synack_ports: Counter = Counter()
            with pcap.open("rb") as f:
                head = f.read(4)
                f.seek(0)
                reader = dpkt.pcapng.Reader(f) if head == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
                for _, buf in reader:
                    pkt_cnt += 1
                    try:
                        eth = dpkt.ethernet.Ethernet(buf)
                        ip = eth.data
                        if not isinstance(ip, dpkt.ip.IP):
                            proto_cnt[type(ip).__name__] += 1
                            continue
                        src_ip = _sock.inet_ntoa(ip.src)
                        dst_ip = _sock.inet_ntoa(ip.dst)
                        l4 = ip.data
                        if isinstance(l4, dpkt.tcp.TCP):
                            proto_cnt["TCP"] += 1
                            tcp_conv[f"{src_ip}:{l4.sport} -> {dst_ip}:{l4.dport}"] += 1
                            if (l4.flags & 0x12) == 0x12:
                                synack_ports[f"{src_ip}:{l4.sport}"] += 1
                            if l4.data and (l4.dport in (80, 8080, 8000) or l4.data.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT "))):
                                try:
                                    req = dpkt.http.Request(l4.data)
                                    http_reqs.append(f"{pkt_cnt}\t{src_ip}\t{dst_ip}:{l4.dport}\t{req.method}\t{req.headers.get('host', '')}\t{req.uri}")
                                except Exception:
                                    pass
                        elif isinstance(l4, dpkt.udp.UDP):
                            proto_cnt["UDP"] += 1
                            udp_conv[f"{src_ip}:{l4.sport} -> {dst_ip}:{l4.dport}"] += 1
                            if l4.dport == 53 or l4.sport == 53:
                                try:
                                    dns = dpkt.dns.DNS(l4.data)
                                    for qd in dns.qd:
                                        dns_q[qd.name] += 1
                                except Exception:
                                    pass
                        else:
                            proto_cnt[type(l4).__name__] += 1
                    except Exception:
                        continue
            lines.append(f"Total packets: {pkt_cnt}")
            lines.append(f"Protocols: {dict(proto_cnt.most_common(15))}")
            if synack_ports:
                lines.append("--- Server Open Ports (SYN+ACK sport, flags & 0x12 == 0x12) Top 30 ---")
                for k, v in synack_ports.most_common(30):
                    lines.append(f"  [{v}x] {k}")
            if tcp_conv:
                lines.append("--- Top TCP Conversations (max 25) ---")
                for k, v in tcp_conv.most_common(25):
                    lines.append(f"  [{v} pkts] {k}")
            if udp_conv:
                lines.append("--- Top UDP Conversations (max 20) ---")
                for k, v in udp_conv.most_common(20):
                    lines.append(f"  [{v} pkts] {k}")
            if http_reqs:
                lines.append(f"--- HTTP Requests (total={len(http_reqs)}, showing up to 80) ---")
                lines.extend(http_reqs[:80])
                if len(http_reqs) > 80:
                    (out_dir / f"http_requests_{pcap.stem}.tsv").write_text("\n".join(http_reqs), encoding="utf-8")
            if dns_q:
                lines.append(f"--- DNS Queries (unique={len(dns_q)}, top 50) ---")
                for k, v in dns_q.most_common(50):
                    lines.append(f"  [{v}x] {k}")
            if pcap.stat().st_size <= 500 * 1024 * 1024:
                obj_lines, cs_hit = _extract_http_objects_dpkt(pcap, out_dir)
                lines.extend(obj_lines)
                if cs_hit:
                    lines = lines[:2] + ["--- ★ Cobalt Strike Beacon/Stager Config (Auto-Extracted) ---", cs_hit] + lines[2:]
        except Exception as e:
            lines.append(f"[WARN] dpkt fallback failed: {e}")
        return "\n".join(lines)

    # Protocol hierarchy
    _, phs, _ = run_cmd([TSHARK, "-r", str(pcap), "-q", "-z", "io,phs"], timeout=90)
    if phs.strip():
        lines.append("--- Protocol Hierarchy ---")
        lines.append("\n".join(phs.strip().splitlines()[:45]))

    # TCP & UDP conversations
    for proto in ("tcp", "udp"):
        _, conv, _ = run_cmd([TSHARK, "-r", str(pcap), "-q", "-z", f"conv,{proto}"], timeout=90)
        clines = [l for l in conv.splitlines() if l.strip()]
        if len(clines) > 4:
            lines.append(f"--- Top {proto.upper()} Conversations (max 25) ---")
            lines.append("\n".join(clines[:28]))

    # HTTP requests
    _, http_out, _ = run_cmd([
        TSHARK, "-r", str(pcap), "-Y", "http.request", "-T", "fields",
        "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport",
        "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri", "-e", "http.user_agent"
    ], timeout=90)
    hlines = [l for l in http_out.splitlines() if l.strip()]
    if hlines:
        lines.append(f"--- HTTP Requests (total={len(hlines)}, showing up to 80) ---")
        lines.extend(hlines[:80])
        if len(hlines) > 80:
            (out_dir / f"http_requests_{pcap.stem}.tsv").write_text(http_out, encoding="utf-8")
            lines.append(f"  (Full list saved to http_requests_{pcap.stem}.tsv)")

    # HTTP POST / form / json payloads preview
    _, post_out, _ = run_cmd([
        TSHARK, "-r", str(pcap), "-Y", "http.request.method == POST || http.file_data", "-T", "fields",
        "-e", "frame.number", "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri",
        "-e", "http.content_type", "-e", "urlencoded-form.value", "-e", "json.value.string"
    ], timeout=90)
    plines = [l for l in post_out.splitlines() if l.strip()]
    if plines:
        lines.append(f"--- HTTP POST / Form / JSON (total={len(plines)}, showing up to 50) ---")
        lines.extend([l[:400] for l in plines[:50]])

    # DNS queries
    _, dns_out, _ = run_cmd([
        TSHARK, "-r", str(pcap), "-Y", "dns.qry.name", "-T", "fields",
        "-e", "dns.qry.name", "-e", "dns.a", "-e", "dns.aaaa", "-e", "dns.txt"
    ], timeout=90)
    dlines = [l.strip() for l in dns_out.splitlines() if l.strip()]
    if dlines:
        cnt = Counter(dlines)
        lines.append(f"--- DNS Queries (unique={len(cnt)}, top 50) ---")
        for item, c in cnt.most_common(50):
            lines.append(f"  [{c}x] {item}")

    # TLS SNI
    _, sni_out, _ = run_cmd([
        TSHARK, "-r", str(pcap), "-Y", "tls.handshake.extensions_server_name", "-T", "fields",
        "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name"
    ], timeout=90)
    slines = [l.strip() for l in sni_out.splitlines() if l.strip()]
    if slines:
        cnt = Counter(slines)
        lines.append(f"--- TLS SNI (unique={len(cnt)}, top 40) ---")
        for item, c in cnt.most_common(40):
            lines.append(f"  [{c}x] {item}")

    # Cleartext auth / interesting protocols (FTP, SMTP, Telnet, SMB, MySQL, ICMP)
    _, misc_out, _ = run_cmd([
        TSHARK, "-r", str(pcap), "-Y", "ftp.request.command || smtp.req.command || pop.request.command || imap.request || mysql.query || http.authorization",
        "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Protocol", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Info"
    ], timeout=90)
    mlines = [l.strip() for l in misc_out.splitlines() if l.strip()]
    if mlines:
        lines.append(f"--- Cleartext Auth / DB / Mail / FTP (total={len(mlines)}, showing up to 50) ---")
        lines.extend([l[:300] for l in mlines[:50]])

    # Export HTTP objects if capture <= 500MB
    cs_section: list[str] = []
    if pcap.stat().st_size <= 500 * 1024 * 1024 and hlines:
        obj_dir = out_dir / "http_objects" / pcap.stem
        obj_dir.mkdir(parents=True, exist_ok=True)
        run_cmd([TSHARK, "-r", str(pcap), "-q", "--export-objects", f"http,{obj_dir}"], timeout=90)
        objs = sorted([f for f in obj_dir.iterdir() if f.is_file()])
        if objs:
            lines.append(f"--- Exported HTTP Objects ({len(objs)} files in http_objects/{pcap.stem}/) ---")
            for o in objs[:30]:
                lines.append(f"  - {o.name} ({o.stat().st_size:,} B)")
            cs_script = Path(__file__).resolve().parent / "cs_beacon_parse.py"
            if cs_script.exists():
                _, cs_out, _ = run_cmd([sys.executable, str(cs_script), "--input", str(obj_dir)], timeout=30)
                if "[HIT]" in cs_out:
                    cs_section = ["--- ★ Cobalt Strike Beacon/Stager Config (Auto-Extracted) ---", cs_out.strip()]
        # Also compute HTTP response baseline & dechunked/gunzipped object index via pure-Python dpkt
        dpkt_lines, dpkt_cs = _extract_http_objects_dpkt(pcap, out_dir)
        lines.extend(dpkt_lines)
        if not cs_section and dpkt_cs:
            cs_section = ["--- ★ Cobalt Strike Beacon/Stager Config (Auto-Extracted) ---", dpkt_cs]

    if cs_section:
        # Insert CS hits near the top (right after PCAP header) so any head/read_file sees it immediately
        lines = lines[:2] + cs_section + lines[2:]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Generic offline PCAP/traffic pre-analyzer")
    ap.add_argument("--input", required=True, help="PCAP file, directory, archive (.zip/.rar), or disk image (.E01/.raw)")
    ap.add_argument("--out", required=True, help="Output directory (e.g. work/ext)")
    args = ap.parse_args()

    inp = Path(args.input).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    pcaps, imgs = discover_pcaps(inp, out_dir)
    report: list[str] = [
        f"# PCAP_SUMMARY for {inp.name}",
        f"Input: {inp}",
        f"Discovered disk images: {[str(x) for x in imgs]}",
        f"Discovered PCAP files ({len(pcaps)}):",
    ]
    for p in pcaps:
        report.append(f"  - {p} ({p.stat().st_size:,} B)")
    report.append("")

    if not pcaps:
        report.append("[!] No .pcap/.pcapng/.cap files auto-discovered. Check unpacked/ or MANIFEST_*.txt for logs, encrypted archives, or non-standard capture paths.")
        # List unpacked files if any
        unpacked = out_dir / "unpacked"
        if unpacked.exists():
            ufiles = sorted([f for f in unpacked.rglob("*") if f.is_file()])[:80]
            report.append(f"--- Unpacked files ({len(ufiles)} shown) ---")
            for f in ufiles:
                report.append(f"  - {f.relative_to(out_dir)} ({f.stat().st_size:,} B)")
    else:
        for p in pcaps[:20]:
            report.append(analyze_pcap(p, out_dir))
            report.append("")

    summary_path = out_dir / "PCAP_SUMMARY.txt"
    summary_path.write_text("\n".join(report), encoding="utf-8")

    idx_lines = [str(p.relative_to(out_dir)) for p in sorted(out_dir.rglob("*")) if p.is_file()]
    (out_dir / "INDEX.txt").write_text("\n".join(idx_lines), encoding="utf-8")
    print(f"[OK] PCAP_SUMMARY generated: {summary_path} ({len(pcaps)} pcaps)")


if __name__ == "__main__":
    main()
