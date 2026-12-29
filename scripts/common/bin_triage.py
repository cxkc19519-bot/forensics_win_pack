#!/usr/bin/env python3
"""
100% generic offline STATIC binary / APK / script / archive / disk-image triage CLI.
STRICTLY STATIC ANALYSIS — NEVER EXECUTES ANY TARGET SAMPLE!
Usage:
  python bin_triage.py --input <file|dir|zip|apk|E01> --out <out_dir> [--password <pw>]
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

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


def _find_cfr_cmd() -> list[str]:
    hit = shutil.which("cfr-decompiler") or shutil.which("cfr")
    if hit:
        return [hit]
    if os.name == "nt":
        java_hit = shutil.which("java") or (r"D:\develop\Java\jdk-21\bin\java.exe" if Path(r"D:\develop\Java\jdk-21\bin\java.exe").is_file() else "")
        if java_hit:
            for base in (Path(r"F:\forensics_tools\cfr"), Path(r"D:\forensics_tools\cfr"), Path(r"C:\forensics_tools\cfr")):
                if base.is_dir():
                    jars = sorted(base.rglob("cfr*.jar"))
                    if jars:
                        return [java_hit, "-jar", str(jars[-1])]
    return ["cfr-decompiler"]


TSK = _find_tsk_dir()
BSDTAR = shutil.which("bsdtar") or (r"C:\Windows\System32\tar.exe" if os.name == "nt" else "/opt/homebrew/opt/libarchive/bin/bsdtar")
JADX_JAVA = Path(shutil.which("java") or (Path.home() / "Applications/JDKs/jdk-21.0.13.1+2/Contents/Home/bin/java"))
JADX_JAR = Path("/Applications/jadx-gui.app/Contents/app/jadx-gui-1.5.7-all.jar")
PY = Path(sys.executable)


def run_cmd(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return res.returncode, res.stdout or "", res.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT>{timeout}s"
    except Exception as e:
        return -1, "", str(e)


def guess_password_from_name(name: str) -> str:
    m = re.search(r"(?:解压密码|密码|password|pass|pwd)[：:\s=]*([A-Za-z0-9_!@#$%^&*.-]+)", name, re.I)
    if m:
        pw = m.group(1).strip("，。、）)")
        return pw
    return ""


def extract_archive(arc: Path, dest: Path, password: str = "") -> str:
    dest.mkdir(parents=True, exist_ok=True)
    pw = password or guess_password_from_name(arc.name)
    suf = arc.suffix.lower()
    note = f"archive={arc.name}, pw_used={bool(pw)}"
    zbin = _find_7z()
    if suf == ".rar" and Path(BSDTAR).exists() and not pw:
        run_cmd([BSDTAR, "-xf", str(arc), "-C", str(dest)], timeout=300)
    elif zbin:
        cmd = [zbin, "x", "-y", f"-o{dest}"]
        if pw:
            cmd.append(f"-p{pw}")
        else:
            cmd.append("-p")
        cmd.append(str(arc))
        rc, out, err = run_cmd(cmd, timeout=300)
        if rc != 0:
            note += f" ({Path(zbin).name} rc={rc}: {(err or out)[-200:].strip()})"
    elif suf == ".zip":
        import zipfile
        try:
            with zipfile.ZipFile(arc) as zf:
                zf.extractall(dest, pwd=pw.encode("utf-8") if pw else None)
        except Exception as e:
            note += f" (zipfile err: {e})"
    else:
        note += " (7z/7zz not found)"
    return note


def calc_hashes(p: Path) -> tuple[str, str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with p.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def extract_interesting_strings(data: bytes, limit: int = 60) -> list[str]:
    # ASCII + UTF-16LE strings
    ascii_s = [m.decode("ascii", "ignore") for m in re.findall(rb"[ -~]{5,200}", data)]
    utf16_s = [m.decode("utf-16le", "ignore") for m in re.findall(rb"(?:[ -~]\x00){5,120}", data)]
    all_s = ascii_s + utf16_s
    patterns = re.compile(
        r"(https?://|ftp://|\b\d{1,3}(?:\.\d{1,3}){3}\b|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|io|top|xyz|vip|cc|ru|hk|tw|onion)\b|"
        r"HKEY_|SOFTWARE\\|CurrentVersion|/etc/|/bin/|/tmp/|/var/|C:\\|cmd\.exe|powershell|chmod|curl|wget|"
        r"AES|RSA|DES|RC4|SHA256|MD5|XOR|base64|flag\{|password|passwd|secret|token|key|encrypt|decrypt|wallet|bitcoin|usdt|telegram|bot|"
        r"LoadLibrary|GetProcAddress|VirtualAlloc|GlobalAlloc|NtFlush|FlushInstructionCache|stub_dump|sim_gpu|"
        r"[A-Za-z0-9_.-]+\.(?:dll|exe|bin|vbs|bat|ps1|bak))",
        re.I,
    )
    hits: list[str] = []
    seen = set()
    for s in all_s:
        s_clean = s.strip()
        if s_clean in seen or len(s_clean) > 220:
            continue
        if patterns.search(s_clean):
            seen.add(s_clean)
            hits.append(s_clean)
            if len(hits) >= limit:
                break
    return hits


def try_static_unpack_upx(p: Path, raw: bytes, patches: list[tuple[int, bytes]], out_dir: Path) -> list[str]:
    """Strictly static UPX unpacker: patches modified UPX signatures on a copy in out_dir and runs `upx -d`."""
    upx_bin = "/opt/homebrew/bin/upx" if Path("/opt/homebrew/bin/upx").exists() else shutil.which("upx")
    if not upx_bin:
        return ["  [PE Static Unpack] upx binary not found on PATH"]
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", p.stem)
    work_copy = out_dir / f"{safe_stem}_upx_unpacked{p.suffix}"
    buf = bytearray(raw)
    for off, repl in patches:
        if 0 <= off <= len(buf) - len(repl):
            buf[off:off + len(repl)] = repl
    work_copy.write_bytes(bytes(buf))
    rc, out, err = run_cmd([upx_bin, "-d", "-f", str(work_copy)], timeout=30)
    if rc != 0:
        try:
            work_copy.unlink()
        except OSError:
            pass
        msg = (err or out).strip().splitlines()[-1] if (err or out).strip() else f"rc={rc}"
        return [f"  [PE Static Unpack] upx -d failed ({msg[:120]})"]

    new_sz = work_copy.stat().st_size
    notes = [f"  [PE Static Unpack] ★ SUCCESS: {work_copy} ({len(raw):,} B -> {new_sz:,} B)"]
    try:
        import pefile
        up_raw = work_copy.read_bytes()
        upe = pefile.PE(data=up_raw, fast_load=True)
        usecs = []
        code_blobs: list[bytes] = []
        for s in upe.sections:
            sname = s.Name.rstrip(b"\x00").decode("utf-8", "replace")
            usecs.append(f"{sname}(raw={s.SizeOfRawData})")
            # Scan non-.rsrc sections (code/rdata/data) for clean unpacked strings
            if sname.lower() != ".rsrc" and s.SizeOfRawData <= 2 * 1024 * 1024:
                code_blobs.append(s.get_data())
        notes.append(f"  [Unpacked PE Sections] {', '.join(usecs)}")
        if code_blobs:
            blob = b"\n".join(code_blobs)
            # Surface file extension patterns, resource/dropper APIs, and interesting strings
            ext_hits = sorted(set(m.decode("ascii", "ignore") for m in re.findall(rb"\*\.[A-Za-z0-9]{1,8}", blob)))
            if ext_hits:
                notes.append(f"  [Unpacked Wildcard Exts ({len(ext_hits)})] {', '.join(ext_hits[:40])}")
            ustr = extract_interesting_strings(blob, limit=25)
            if ustr:
                notes.append(f"  [Unpacked Code/Data Strings ({len(ustr)})]:")
                for s in ustr[:20]:
                    notes.append(f"    {s}")
    except Exception as e:
        notes.append(f"  [Unpacked PE inspect note] {e}")
    return notes


def detect_pe_packer_and_bundler(pe, raw: bytes, p: Path | None = None, out_dir: Path | None = None) -> list[str]:
    """100% generic static detector for outer PE packers (incl. modified UPX) vs inner bundlers."""
    notes: list[str] = []
    hdr = raw[:0x800]

    # 1. Check UPX p_info magic in PE header: "<ver>\x00<3-char>!" (standard is "UPX!")
    upx_ver = ""
    magic_hits: list[tuple[int, str]] = []
    for m in re.finditer(rb"(\d\.\d{2})\x00([ -~]{3}!)", hdr):
        upx_ver = m.group(1).decode("ascii", "replace")
        sig = m.group(2).decode("ascii", "replace")
        magic_hits.append((m.start(2), sig))

    # 2. Check UPX section layout: Section 0 has raw_size==0 & virt_size>0, and sections end with '0'/'1'
    sec_info = []
    for s in pe.sections:
        sname = s.Name.rstrip(b"\x00").decode("latin1", "replace")
        sec_off = s.get_file_offset()
        sec_info.append((sec_off, sname, s.Misc_VirtualSize, s.SizeOfRawData))

    has_upx_layout = (
        len(sec_info) >= 2
        and sec_info[0][3] == 0
        and sec_info[0][2] > 0
        and sec_info[1][3] > 0
        and (
            (len(sec_info[0][1]) == 4 and sec_info[0][1].endswith("0") and len(sec_info[1][1]) == 4 and sec_info[1][1].endswith("1"))
            or bool(magic_hits)
        )
    )

    if has_upx_layout or magic_hits:
        mods: list[str] = []
        patches: list[tuple[int, bytes]] = []
        if len(sec_info) >= 1 and sec_info[0][1] != "UPX0" and (sec_info[0][3] == 0 and sec_info[0][1].endswith("0")):
            mods.append(f"@{hex(sec_info[0][0])}: UPX0 -> {sec_info[0][1]}")
            patches.append((sec_info[0][0], b"UPX0"))
        if len(sec_info) >= 2 and sec_info[1][1] != "UPX1" and sec_info[1][1].endswith("1"):
            mods.append(f"@{hex(sec_info[1][0])}: UPX1 -> {sec_info[1][1]}")
            patches.append((sec_info[1][0], b"UPX1"))
        for off, sig in magic_hits:
            if sig != "UPX!":
                mods.append(f"@{hex(off)}: UPX! -> {sig} (UPX v{upx_ver})")
                patches.append((off, b"UPX!"))
        if mods:
            notes.append(f"  [PE Packer] ★ UPX (v{upx_ver or '?'}) — MODIFIED SIGNATURES DETECTED (count={len(mods)}):")
            for idx, mdesc in enumerate(mods, 1):
                notes.append(f"    {idx}. {mdesc}")
        else:
            notes.append(f"  [PE Packer] ★ UPX (v{upx_ver or '?'}, standard unmodified signatures)")

        if p is not None and out_dir is not None:
            notes.extend(try_static_unpack_upx(p, raw, patches, out_dir))
    else:
        sec_names = {s[1].upper() for s in sec_info}
        for known in ("ASPACK", "MPRESS", "VMP0", "THEMIDA", "ENIGMA"):
            if any(known in sn for sn in sec_names):
                notes.append(f"  [PE Packer] Possible packer section detected: {known}")
                break

    # 3. Inner overlay/bundler detection (distinct from outer PE packer)
    mei_off = raw.find(b"MEI\x0c\x0b\x0a\x0b\x0e")
    if mei_off != -1:
        notes.append(
            f"  [PE Overlay/Bundler] PyInstaller CArchive @ {hex(mei_off)} "
            "(inner Python package uses zlib; NOTE: do NOT confuse inner PyInstaller zlib with outer PE packer/compression!)"
        )
    return notes


def triage_pe(p: Path, out_dir: Path | None = None) -> list[str]:
    out = []
    try:
        import pefile
        import struct
        raw = p.read_bytes()
        pe = pefile.PE(data=raw, fast_load=False)
        ts = pe.FILE_HEADER.TimeDateStamp
        dt = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        mach = hex(pe.FILE_HEADER.Machine)
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        img_base = pe.OPTIONAL_HEADER.ImageBase
        cs = pe.OPTIONAL_HEADER.CheckSum
        try:
            calc_cs = pe.generate_checksum()
        except Exception:
            calc_cs = None
        if cs == 0:
            cs_note = "CheckSum=0x0 (normal for non-driver EXE/DLL; does NOT mean modified)"
        elif calc_cs is not None and cs == calc_cs:
            cs_note = f"CheckSum={hex(cs)} (MATCH)"
        else:
            cs_note = f"CheckSum={hex(cs)} (calc={hex(calc_cs) if calc_cs is not None else '?'})"
        ep_detail = f"EntryPoint={hex(ep_rva)}"
        try:
            ep_off = pe.get_offset_from_rva(ep_rva)
            if 0 <= ep_off < len(raw):
                ep_bytes = raw[ep_off : ep_off + 16].hex().upper()
                ep_detail += f" (file_off={hex(ep_off)}, bytes16={ep_bytes})"
        except Exception:
            pass
        out.append(f"  [PE] Machine={mach}, ImageBase={hex(img_base)}, CompileTime={dt}, {ep_detail}, {cs_note}")
        for version in getattr(pe, 'VS_FIXEDFILEINFO', ()) or ():
            for label in ('FileVersion', 'ProductVersion'):
                high, low = getattr(version, label + 'MS'), getattr(version, label + 'LS')
                value = '.'.join(map(str, (high >> 16, high & 0xffff, low >> 16, low & 0xffff)))
                out.append(f'  [PE VERSION] {label}={value} (VS_FIXEDFILEINFO)')
        secs = []
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("utf-8", "replace")
            secs.append(f"{name}(vsize={hex(s.Misc_VirtualSize)}, raw={s.SizeOfRawData}, ent={s.get_entropy():.2f})")
        out.append(f"  [PE Sections] {', '.join(secs)}")
        out.extend(detect_pe_packer_and_bundler(pe, raw, p=p, out_dir=out_dir))
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            dll_cnt = len(pe.DIRECTORY_ENTRY_IMPORT)
            total_by_name = 0
            total_by_ord = 0
            imps = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", "replace")
                by_name = [f.name.decode("utf-8", "replace") for f in entry.imports if f.name]
                by_ord = sum(1 for f in entry.imports if not f.name)
                total_by_name += len(by_name)
                total_by_ord += by_ord
                if len(imps) < 15:
                    preview = ",".join(by_name[:6]) + ("..." if len(by_name) > 6 else "")
                    imps.append(f"{dll}(name={len(by_name)},ord={by_ord}):[{preview}]")
            out.append(f"  [PE Imports] dlls={dll_cnt}, total_by_name={total_by_name}, total_by_ord={total_by_ord} | {'; '.join(imps)}")
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            exps = [e.name.decode("utf-8", "replace") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols[:20] if e.name]
            if exps:
                out.append(f"  [PE Exports ({len(pe.DIRECTORY_ENTRY_EXPORT.symbols)})] {', '.join(exps)}")
        if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC") and pe.DIRECTORY_ENTRY_BASERELOC:
            blk_cnt = len(pe.DIRECTORY_ENTRY_BASERELOC)
            active_entries = []
            total_entries = 0
            for blk in pe.DIRECTORY_ENTRY_BASERELOC:
                for rel in blk.entries:
                    if rel.type != 0:  # skip IMAGE_REL_BASED_ABSOLUTE padding
                        total_entries += 1
                        if len(active_entries) < 4:
                            val_s = ""
                            try:
                                roff = pe.get_offset_from_rva(rel.rva)
                                if 0 <= roff <= len(raw) - 4:
                                    val_s = f"@{hex(struct.unpack_from('<I', raw, roff)[0])}"
                            except Exception:
                                pass
                            active_entries.append(f"rva={hex(rel.rva)}(t={rel.type}){val_s}")
            out.append(f"  [PE BaseReloc] blocks={blk_cnt}, active_entries={total_entries} | first: {', '.join(active_entries)}")
        # Scan for embedded PE headers (heuristic: 'MZ' + valid e_lfanew -> 'PE\0\0')
        emb_pe = []
        for off in range(0x40, max(0x40, len(raw) - 0x100)):
            if raw[off : off + 2] == b"MZ":
                lfanew = struct.unpack_from("<I", raw, off + 0x3C)[0]
                if 0x40 <= lfanew <= 0x1000 and off + lfanew + 4 <= len(raw) and raw[off + lfanew : off + lfanew + 4] == b"PE\x00\x00":
                    emb_pe.append(hex(off))
                    if len(emb_pe) >= 6:
                        break
        if emb_pe:
            out.append(f"  [PE Embedded MZ/PE] {', '.join(emb_pe)}")
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(dbg, "entry") and hasattr(dbg.entry, "PdbFileName"):
                    out.append(f"  [PE PDB] {dbg.entry.PdbFileName.rstrip(b'\\x00').decode('utf-8', 'replace')}")
    except Exception as e:
        out.append(f"  [PE parse error] {e}")
    return out


def triage_elf(p: Path) -> list[str]:
    out = []
    try:
        from elftools.elf.elffile import ELFFile
        with p.open("rb") as f:
            elf = ELFFile(f)
            out.append(f"  [ELF] Class={elf.elfclass}-bit, Arch={elf.get_machine_arch()}, Type={elf.header['e_type']}, Entry={hex(elf.header['e_entry'])}")
            secs = [s.name for s in elf.iter_sections() if s.name][:20]
            out.append(f"  [ELF Sections] {', '.join(secs)}")
            dyn = elf.get_section_by_name(".dynamic")
            if dyn:
                needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
                if needed:
                    out.append(f"  [ELF Needed] {', '.join(needed[:15])}")
            symtab = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
            if symtab:
                funcs = [s.name for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s.name][:30]
                if funcs:
                    out.append(f"  [ELF Funcs (top 30)] {', '.join(funcs)}")
    except Exception as e:
        out.append(f"  [ELF parse error] {e}")
    return out


def triage_apk(p: Path, out_dir: Path) -> list[str]:
    out = []
    jadx_out = out_dir / "jadx" / p.stem
    if JADX_JAVA.exists() and JADX_JAR.exists():
        if not jadx_out.exists() or not any(jadx_out.iterdir()):
            jadx_out.mkdir(parents=True, exist_ok=True)
            run_cmd([str(JADX_JAVA), "-Xmx4g", "-cp", str(JADX_JAR), "jadx.cli.JadxCLI", "--threads-count", "8", "-d", str(jadx_out), str(p)], timeout=180)
        out.append(f"  [APK JADX] Decompiled to {jadx_out}")
        manifest = jadx_out / "resources" / "AndroidManifest.xml"
        if manifest.exists():
            txt = manifest.read_text(encoding="utf-8", errors="replace")
            pkg = re.search(r'package="([^"]+)"', txt)
            acts = re.findall(r'<activity[^>]+android:name="([^"]+)"', txt)
            svcs = re.findall(r'<service[^>]+android:name="([^"]+)"', txt)
            rcvs = re.findall(r'<receiver[^>]+android:name="([^"]+)"', txt)
            perms = re.findall(r'uses-permission[^>]+android:name="([^"]+)"', txt)
            out.append(f"  [APK Package] {pkg.group(1) if pkg else '?'}")
            if acts:
                out.append(f"  [APK Activities] {', '.join(acts[:12])}")
            if svcs:
                out.append(f"  [APK Services] {', '.join(svcs[:10])}")
            if rcvs:
                out.append(f"  [APK Receivers] {', '.join(rcvs[:10])}")
            if perms:
                out.append(f"  [APK Permissions] {', '.join(perms[:15])}")
        # List .so and user java files
        sos = sorted([str(x.relative_to(jadx_out)) for x in jadx_out.rglob("*.so")])
        if sos:
            out.append(f"  [APK Native .so] {', '.join(sos[:20])}")
        src_dir = jadx_out / "sources"
        if src_dir.exists():
            java_files = [
                str(x.relative_to(src_dir)) for x in sorted(src_dir.rglob("*.java"))
                if not str(x.relative_to(src_dir)).startswith(("androidx/", "android/", "kotlin/", "kotlinx/", "com/google/", "okhttp3/", "okio/"))
            ]
            out.append(f"  [APK App Java Files ({len(java_files)} total, first 30)] {', '.join(java_files[:30])}")
    return out


def triage_disk_image(img: Path, out_dir: Path) -> list[str]:
    out = [f"=== Disk Image: {img.name} ({img.stat().st_size:,} B) ==="]
    _, mmls_out, _ = run_cmd([str(TSK / "mmls"), str(img)], timeout=30)
    if mmls_out.strip():
        out.append("--- mmls ---")
        out.append(mmls_out.strip())
    offsets = []
    for line in mmls_out.splitlines():
        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+\d+\s+(\d+)\s+(.+)$", line)
        if m and int(m.group(2)) > 2048 and not any(k in m.group(3).lower() for k in ("unallocated", "primary table", "safety table", "efi system")):
            offsets.append(m.group(1))
    if not offsets:
        offsets = ["0"]
    need_docker = False
    for off in offsets:
        fls_cmd = [str(TSK / "fls"), "-r", "-p"] + (["-o", off] if off != "0" else []) + [str(img)]
        _, fls_out, _ = run_cmd(fls_cmd, timeout=180)
        if fls_out.strip():
            mp = out_dir / f"MANIFEST_{img.stem}_o{off}.txt"
            mp.write_text(fls_out, encoding="utf-8", errors="replace")
            nlines = len(fls_out.splitlines())
            out.append(f"  Partition offset {off}: {nlines} entries -> {mp.name}")
        else:
            need_docker = True

    docker_bin = "/Users/haomyang/.docker/bin/docker" if Path("/Users/haomyang/.docker/bin/docker").exists() else (shutil.which("docker") or "")
    if need_docker and docker_bin and os.name != "nt":
        dscript = r"""
set -u
IMG="$1"
mkdir -p /mnt/ewf /mnt/vol /mnt/ovl
LOOP=""; EWF=0; OVL_LOOP=""
cleanup(){
  umount /mnt/ovl 2>/dev/null||true
  umount /mnt/vol 2>/dev/null||true
  [ -n "$OVL_LOOP" ] && losetup -d "$OVL_LOOP" 2>/dev/null||true
  vgchange -an >/dev/null 2>&1||true
  [ -n "$LOOP" ] && { kpartx -dv "$LOOP" >/dev/null 2>&1||true; losetup -d "$LOOP" 2>/dev/null||true; }
  [ "$EWF" -eq 1 ] && umount /mnt/ewf 2>/dev/null||true
}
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
    echo "MOUNTED|$TAG|$DEV|$FS"
    find /mnt/vol -xdev -maxdepth 8 -printf '%y %s %P\n' 2>/dev/null | head -n 60000 > "/out/MANIFEST_docker_${TAG}.txt"
    umount /mnt/vol 2>/dev/null || true
  fi
  # OpenWrt SquashFS + writable F2FS/ext4 overlay detection
  if [ "$FS" = "squashfs" ]; then
    OVL_OFF=$(python3 -c '
import struct, sys
with open(sys.argv[1], "rb") as f:
    hdr = f.read(64)
    if hdr[:4] == b"hsqs":
        bu = struct.unpack("<Q", hdr[40:48])[0]
        base = (bu + 65535) // 65536 * 65536
        for off in range(base, base + 4*1024*1024, 65536):
            f.seek(off); b = f.read(2048)
            if len(b) >= 1084 and (b[1024:1028] == b"\x10\x20\xf5\xf2" or b[1080:1082] == b"\x53\xef"):
                print(off); break
' "$DEV" 2>/dev/null || true)
    if [ -n "$OVL_OFF" ]; then
      OVL_LOOP=$(losetup -f --show -r -o "$OVL_OFF" "$DEV" 2>/dev/null || true)
      if [ -n "$OVL_LOOP" ]; then
        OFS=$(blkid -o value -s TYPE "$OVL_LOOP" 2>/dev/null || echo overlay)
        if mount -o ro,norecovery "$OVL_LOOP" /mnt/ovl 2>/dev/null || mount -o ro,noload "$OVL_LOOP" /mnt/ovl 2>/dev/null || mount -o ro "$OVL_LOOP" /mnt/ovl 2>/dev/null; then
          echo "MOUNTED|${TAG}_overlay_${OVL_OFF}|$DEV+$OVL_OFF|$OFS"
          find /mnt/ovl -xdev -maxdepth 8 -printf '%y %s %P\n' 2>/dev/null | head -n 60000 > "/out/MANIFEST_docker_${TAG}_overlay.txt"
          mkdir -p "/out/openwrt_overlay"
          cp -r /mnt/ovl/upper /out/openwrt_overlay/ 2>/dev/null || cp -r /mnt/ovl/* /out/openwrt_overlay/ 2>/dev/null || true
          umount /mnt/ovl 2>/dev/null || true
        fi
        losetup -d "$OVL_LOOP" 2>/dev/null || true; OVL_LOOP=""
      fi
    fi
  fi
done
"""
        rc, sout, serr = run_cmd([
            docker_bin, "run", "--rm", "--privileged",
            "-v", f"{img.parent}:/evi:ro",
            "-v", f"{out_dir}:/out",
            "forensics-linux:offline", "bash", "-c", dscript, "--", img.name,
        ], timeout=240)
        for l in sout.splitlines():
            if l.startswith("MOUNTED|"):
                out.append(f"  [Docker forensics-linux:offline] {l}")
    return out


def triage_file(p: Path, out_dir: Path) -> list[str]:
    sz = p.stat().st_size
    lines = [f"--- File: {p.name} ({sz:,} B) | Path: {p} ---"]
    _, ftype, _ = run_cmd(["file", "-b", str(p)], timeout=15)
    ftype = ftype.strip()
    lines.append(f"  Type: {ftype}")

    if sz <= 200 * 1024 * 1024:
        md5, sha1, sha256 = calc_hashes(p)
        lines.append(f"  MD5={md5} | SHA1={sha1} | SHA256={sha256}")

    # APK
    if p.suffix.lower() == ".apk" or ("Android" in ftype and "Zip" in ftype):
        lines.extend(triage_apk(p, out_dir))
        return lines

    # JAR
    if p.suffix.lower() == ".jar":
        cfr_dir = out_dir / "cfr" / p.stem
        cfr_dir.mkdir(parents=True, exist_ok=True)
        run_cmd(_find_cfr_cmd() + [str(p), "--outputdir", str(cfr_dir)], timeout=120)
        lines.append(f"  [JAR CFR] Decompiled to {cfr_dir}")
        return lines

    # PYC
    if p.suffix.lower() == ".pyc":
        dis_path = out_dir / f"{p.stem}.pyc.dis.txt"
        rc, dis_out, _ = run_cmd([str(PY), "-m", "xdis.bin.pydisasm", str(p)], timeout=60)
        if dis_out.strip():
            dis_path.write_text(dis_out, encoding="utf-8")
            lines.append(f"  [PYC xdis] Saved disassembly ({len(dis_out.splitlines())} lines) -> {dis_path.name}")
        return lines

    # Read up to 30MB for header/UPX/strings
    if sz > 100 * 1024 * 1024:
        lines.append("  [Skip deep binary scan: >100MB]")
        return lines

    data = p.read_bytes()[:30 * 1024 * 1024]

    # UPX check & static unpack on COPY
    target = p
    if b"UPX!" in data[:65536] or b"UPX0" in data[:65536]:
        unp_dir = out_dir / "upx_unpacked"
        unp_dir.mkdir(parents=True, exist_ok=True)
        unp = unp_dir / p.name
        shutil.copy2(p, unp)
        rc, _, _ = run_cmd(["upx", "-d", str(unp)], timeout=30)
        if rc == 0:
            lines.append(f"  [UPX] Packed with UPX! Static unpacked copy -> {unp}")
            target = unp
            data = target.read_bytes()[:30 * 1024 * 1024]
        else:
            lines.append("  [UPX] Detected UPX signature (standard upx -d failed; may be modified header)")

    if data[:2] == b"MZ":
        lines.extend(triage_pe(target, out_dir / "unpacked"))
    elif data[:4] == b"\x7fELF":
        lines.extend(triage_elf(target))

    # Interesting strings
    hits = extract_interesting_strings(data, limit=50)
    if hits:
        lines.append(f"  [Interesting Strings ({len(hits)})]:")
        for h in hits[:40]:
            lines.append(f"    {h}")
    return lines


def main():
    ap = argparse.ArgumentParser(description="Generic offline STATIC binary/APK/archive triage CLI")
    ap.add_argument("--input", required=True, help="Target file, archive, directory, or disk image")
    ap.add_argument("--out", default="", help="Optional output directory (omit to print to stdout)")
    ap.add_argument("--password", default="", help="Optional archive password")
    args = ap.parse_args()

    inp = Path(args.input).expanduser().resolve()
    stdout_mode = not bool(args.out)
    out_dir = Path(args.out).expanduser().resolve() if args.out else Path("/tmp/bin_triage_tmp")
    out_dir.mkdir(parents=True, exist_ok=True)

    report: list[str] = [f"# BIN_TRIAGE_SUMMARY for {inp.name}", f"Input: {inp}", ""]

    targets: list[Path] = []
    disk_imgs: list[Path] = []

    if inp.is_file():
        suf = inp.suffix.lower()
        if suf in {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}:
            unpacked = out_dir / "unpacked"
            if inp.stat().st_size > 5 * 1024 * 1024 * 1024:
                report.append(f"[Large Archive >5GB ({inp.stat().st_size:,} B)] Selectively extracting non-RAM disk image/files:")
                zbin = _find_7z()
                if zbin:
                    _, lst, _ = run_cmd([zbin, "l", str(inp)], timeout=60)
                    report.append(lst[:3000])
                    if not unpacked.exists() or not any(unpacked.iterdir()):
                        unpacked.mkdir(parents=True, exist_ok=True)
                        run_cmd([zbin, "x", "-y", f"-o{unpacked}", "-x!*ram*", "-x!*RAM*", "-x!*vmem*", "-x!*mem.raw*", str(inp)], timeout=600)
                else:
                    report.append("[WARN] 7z/7zz not found; cannot selectively extract >5GB archive.")
            else:
                if not unpacked.exists() or not any(unpacked.iterdir()):
                    note = extract_archive(inp, unpacked, args.password)
                    report.append(f"[Archive Extracted] {note}")
            # Recursive nested archive extraction (up to 2 inner levels, excluding .apk/.jar and >2GB)
            nested_exts = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"}
            extracted_wrappers: set[Path] = set()
            for depth in range(2):
                found_new = False
                for cand in sorted(unpacked.rglob("*")):
                    if not cand.is_file() or cand.name.startswith("._") or cand in extracted_wrappers:
                        continue
                    if cand.suffix.lower() in nested_exts and cand.stat().st_size <= 2 * 1024 * 1024 * 1024:
                        sub_dst = cand.parent / f"{cand.stem}_nested"
                        if not sub_dst.exists() or not any(sub_dst.iterdir()):
                            note = extract_archive(cand, sub_dst, args.password)
                            report.append(f"[Nested Archive L{depth+1} Extracted] {note} -> {sub_dst.relative_to(out_dir)}")
                        if sub_dst.exists() and any(sub_dst.iterdir()):
                            extracted_wrappers.add(cand)
                            found_new = True
                if not found_new:
                    break
            for f in sorted(unpacked.rglob("*")):
                if f.is_file() and not f.name.startswith("._") and f not in extracted_wrappers:
                    if f.suffix.lower() in {".e01", ".001", ".raw", ".dd", ".img"} and f.stat().st_size > 10 * 1024 * 1024:
                        disk_imgs.append(f)
                    else:
                        targets.append(f)
        elif suf in {".e01", ".001", ".raw", ".dd", ".img"}:
            disk_imgs.append(inp)
        else:
            targets.append(inp)
    elif inp.is_dir():
        for f in sorted(inp.rglob("*")):
            if f.is_file() and not f.name.startswith("._"):
                if f.suffix.lower() in {".e01", ".001", ".raw", ".dd", ".img"} and f.stat().st_size > 10 * 1024 * 1024:
                    disk_imgs.append(f)
                else:
                    targets.append(f)

    for img in disk_imgs:
        report.extend(triage_disk_image(img, out_dir))
        report.append("")

    if targets:
        report.append(f"=== Discovered Files ({len(targets)} total, triaging up to 25) ===")
        for f in targets[:25]:
            report.extend(triage_file(f, out_dir))
            report.append("")

    if stdout_mode:
        print("\n".join(report))
        return

    summary_path = out_dir / "BIN_TRIAGE_SUMMARY.txt"
    summary_path.write_text("\n".join(report), encoding="utf-8")

    idx_lines = [str(p.relative_to(out_dir)) for p in sorted(out_dir.rglob("*")) if p.is_file()]
    (out_dir / "INDEX.txt").write_text("\n".join(idx_lines), encoding="utf-8")
    print(f"[OK] BIN_TRIAGE_SUMMARY generated: {summary_path} ({len(targets)} files, {len(disk_imgs)} disk images)")


if __name__ == "__main__":
    main()
