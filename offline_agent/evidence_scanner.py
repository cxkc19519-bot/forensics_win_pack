#!/usr/bin/env python3
"""
100% offline evidence discovery & content-fingerprint classifier.
Supports multiple root paths (folders, files, VeraCrypt mounted /Volumes/*).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

SKIP_NAMES = {".DS_Store", ".Spotlight-V100", ".Trashes", ".fseventsd", "__MACOSX", "System Volume Information"}
EVI_EXTS = {
    ".pcap", ".pcapng", ".cap",
    ".e01", ".ex01", ".dd", ".raw", ".img", ".vmdk", ".vhdx", ".vhd", ".vdi", ".qcow2",
    ".tar", ".tgz", ".gz", ".zip", ".7z", ".rar", ".ab", ".npbk", ".ldbk",
    ".exe", ".dll", ".elf", ".apk", ".ipa", ".bin", ".pyc", ".jar",
    ".vmem", ".dmp", ".mem", ".lime",
}


def run_quick(cmd: list[str], timeout: int = 3) -> str:
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return (r.stdout or "").strip()
    except Exception:
        return ""


import shutil
import zipfile

def _find_7z() -> str:
    for cand in ("7z", "7zz", r"C:\Program Files\7-Zip\7z.exe", "/opt/homebrew/bin/7z"):
        hit = shutil.which(cand) or (cand if Path(cand).exists() else "")
        if hit:
            return hit
    return ""


def peek_archive_entries(p: Path) -> str:
    ext = p.suffix.lower()
    if ext in {".zip", ".npbk", ".ldbk", ".apk"}:
        try:
            with zipfile.ZipFile(p) as zf:
                return "\n".join(zf.namelist()[:80]).lower()
        except Exception:
            pass
    if ext in {".zip", ".7z", ".rar", ".npbk", ".ldbk", ".apk"}:
        zbin = _find_7z()
        if zbin:
            out = run_quick([zbin, "l", "-slt", str(p)], timeout=3)
            return "\n".join(out.splitlines()[:80]).lower()
    if ext in {".tar", ".tgz", ".gz"} and p.stat().st_size < 20 * 1024 * 1024 * 1024:
        out = run_quick(["tar", "-tf", str(p)], timeout=3)
        return "\n".join(out.splitlines()[:60]).lower()
    return ""


def classify_file(p: Path) -> tuple[str, str]:
    sp = str(p)
    low = sp.lower()
    name_low = p.name.lower()
    ext = p.suffix.lower()

    # 1. Unambiguous network captures
    if ext in {".pcap", ".pcapng", ".cap"}:
        return "net", f"流量包后缀 ({ext})"

    # 2. Unambiguous program samples
    if ext in {".exe", ".dll", ".elf", ".pyc", ".jar"}:
        return "prog", f"可执行/程序样本 ({ext})"
    if ext == ".apk":
        return "mobile" if "手机" in sp else "prog", f"APK 样本 ({ext})"

    # 3. Emulator backups (.npbk/.ldbk) -> mobile
    if ext in {".npbk", ".ldbk", ".ab"}:
        return "mobile", f"手机/模拟器备份 ({ext})"

    # 4. Path keyword hints (strong prior in competition evidence folders)
    if "流量" in sp or "pcap" in low:
        return "net", "路径含流量特征"
    if "服务器" in sp or "esxi" in low or "exsi" in low or "centos" in low or "ubuntu" in low or "debian" in low:
        return "server", "路径含服务器/Linux特征"
    if re.search(r"(?<![a-z0-9])mobile(?![a-z0-9])", low) or "手机" in sp or "android" in low or "iphone" in low or "ios" in low:
        return "mobile", "路径含手机特征"
    if "程序" in sp or "逆向" in sp or "malware" in low or "恶意" in sp:
        return "prog", "路径含程序/逆向特征"
    if "计算机" in sp or "windows" in low or "pc" in name_low or "主机" in sp:
        return "comp", "路径含计算机/主机特征"

    # 5. Content fingerprint for archives / ambiguous files
    if ext in {".tar", ".tgz", ".zip", ".7z", ".rar"}:
        listing = peek_archive_entries(p)
        if any(k in listing for k in ("idevice_info.txt", "manifest.mbdb", "homedomain/library/", "var/mobile/", "manifest.db\ninfo.plist", "com.apple.commcenter", "dcim/", "data/data/", "com.tencent.mm", "sms.db", "mmssms.db", "android")):
            return "mobile", "压缩包内容指纹: 手机数据"
        if any(k in listing for k in (".pcap", ".pcapng")):
            return "net", "压缩包内容指纹: 含流量包"
        if any(k in listing for k in ("windows/system32", "ntuser.dat", ".evtx", "users/")):
            return "comp", "压缩包内容指纹: Windows镜像"
        if any(k in listing for k in ("etc/passwd", "var/log/", ".vmdk")):
            return "server", "压缩包内容指纹: Linux/服务器"
        if any(k in listing for k in (".exe", ".elf", ".apk", ".dll")):
            return "prog", "压缩包内容指纹: 含可执行样本"

    if ext in {".e01", ".ex01", ".dd", ".raw", ".img", ".vmdk", ".vhdx", ".vhd", ".vdi", ".qcow2", ".vmem", ".dmp"}:
        ftype = run_quick(["file", "-b", str(p)], timeout=2).lower() if shutil.which("file") else ""
        if "linux" in ftype or "ext4" in ftype or "xfs" in ftype:
            return "server", f"文件头指纹: {ftype[:40]}"
        return "comp", f"磁盘/内存镜像 ({ext})"

    return "comp", f"默认归类 ({ext or 'file'})"


def is_extracted_os_root(d: Path) -> tuple[str, str] | None:
    """Detect if a directory itself is a mounted/extracted mobile, Windows, or Linux root."""
    try:
        names = {c.name.lower() for c in d.iterdir()}
    except OSError:
        return None
    if ("dcim" in names or "media" in names) and ("data" in names or "user" in names or "app" in names):
        return "mobile", "目录指纹: 已解压/挂载手机文件系统"
    if "windows" in names and ("users" in names or "program files" in names):
        return "comp", "目录指纹: 已挂载 Windows 分区"
    if "etc" in names and ("var" in names or "usr" in names or "home" in names):
        return "server", "目录指纹: 已挂载 Linux 根分区"
    return None


def scan_evidence_paths(raw_paths: list[str]) -> list[dict]:
    items: list[dict] = []
    seen: set[str] = set()

    for rp in raw_paths:
        rp = rp.strip().strip('"').strip("'")
        if not rp:
            continue
        root = Path(rp).expanduser()
        if not root.exists():
            continue
        root = root.resolve()

        if root.is_file():
            mode, reason = classify_file(root)
            items.append({
                "path": str(root),
                "name": root.name,
                "size_mb": round(root.stat().st_size / (1024 * 1024), 2),
                "kind": "file",
                "mode": mode,
                "reason": reason,
            })
            continue

        # Check if root itself is an extracted OS root
        os_hit = is_extracted_os_root(root)
        if os_hit:
            items.append({
                "path": str(root),
                "name": root.name,
                "size_mb": 0.0,
                "kind": "dir",
                "mode": os_hit[0],
                "reason": os_hit[1],
            })
            continue

        # Walk up to depth 3 to discover evidence files or mounted OS subdirs
        for cur_root, dirs, files in os.walk(root):
            cur_p = Path(cur_root)
            rel_depth = len(cur_p.relative_to(root).parts)
            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_NAMES and not d.startswith(".")]

            # Stop descending into mounted/extracted OS roots
            sub_os = is_extracted_os_root(cur_p) if rel_depth > 0 else None
            if sub_os:
                sp = str(cur_p)
                if sp not in seen:
                    seen.add(sp)
                    items.append({
                        "path": sp,
                        "name": str(cur_p.relative_to(root)),
                        "size_mb": 0.0,
                        "kind": "dir",
                        "mode": sub_os[0],
                        "reason": sub_os[1],
                    })
                dirs[:] = []
                continue

            if rel_depth >= 3:
                dirs[:] = []

            for fn in sorted(files):
                if fn.startswith(".") or fn in SKIP_NAMES:
                    continue
                fp = cur_p / fn
                ext = fp.suffix.lower()
                # Skip secondary E01 segments (.E02..E99) and VMDK split data slices (-s002.vmdk)
                if re.match(r"^\.e(?:0[2-9]|[1-9]\d)$", ext) or re.search(r"-s\d{3}\.vmdk$", fn.lower()):
                    continue
                if re.search(r"-flat\.vmdk$", fn.lower()) and (cur_p / fn.replace("-flat.vmdk", ".vmdk")).exists():
                    continue
                if ext not in EVI_EXTS:
                    continue
                sp = str(fp)
                if sp in seen:
                    continue
                seen.add(sp)
                mode, reason = classify_file(fp)
                try:
                    sz = round(fp.stat().st_size / (1024 * 1024), 2)
                except OSError:
                    sz = 0.0
                items.append({
                    "path": sp,
                    "name": str(fp.relative_to(root)),
                    "size_mb": sz,
                    "kind": "file",
                    "mode": mode,
                    "reason": reason,
                })

    return items


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline evidence scanner & auto-classifier")
    ap.add_argument("--paths", nargs="+", required=True, help="One or more directories/files/volumes")
    args = ap.parse_args()
    res = scan_evidence_paths(args.paths)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
