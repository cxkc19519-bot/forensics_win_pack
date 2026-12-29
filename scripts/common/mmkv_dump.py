#!/usr/bin/env python3
"""
Android MMKV 通用离线解析工具（零外部依赖）。
自动识别 MMKV v1 头部（4 字节长度 + 可选 4 字节序列标记），按 append-only 顺序还原全部键值对，
自动剥离字符串值前缀 varint 长度，并标出疑似 AES/Base64 密文以提示静态反编译 APK。
"""
import argparse
import re
import struct
from pathlib import Path

SUSPECT_KEY_RE = re.compile(r"(aes|enc|crypt|pwd|pass|pin|priv|lock|secret|token|key|user|gesture)", re.I)
B64_LIKE_RE = re.compile(r"^[A-Za-z0-9+/=\r\n_-]{48,}$")


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res, shift = 0, 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    raise ValueError("EOF")


def try_parse(data: bytes, start_offset: int) -> list[tuple[str, bytes]]:
    if len(data) < 8:
        return []
    total_len = struct.unpack_from("<I", data, 0)[0]
    end = min(len(data), 4 + total_len)
    pos = start_offset
    entries: list[tuple[str, bytes]] = []
    while pos < end:
        try:
            klen, p2 = read_varint(data, pos)
            if klen == 0 or klen > 512 or p2 + klen > end:
                break
            kbytes = data[p2 : p2 + klen]
            if any(b < 0x20 or b == 0x7F for b in kbytes):
                break
            key = kbytes.decode("utf-8")
            vlen, p4 = read_varint(data, p2 + klen)
            if p4 + vlen > end:
                break
            val = data[p4 : p4 + vlen]
            entries.append((key, val))
            pos = p4 + vlen
        except Exception:
            break
    return entries


def format_value(val: bytes) -> tuple[str, bool]:
    """返回 (展示字符串, 是否疑似密文)。"""
    if not val:
        return "<empty>", False
    # 尝试按 MMKV string/bytes（前缀 varint 长度）解析
    try:
        slen, spos = read_varint(val, 0)
        if spos + slen == len(val) and slen > 0:
            raw = val[spos : spos + slen]
            txt = raw.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
                is_cipher = bool(B64_LIKE_RE.match(txt.strip())) and " " not in txt.strip()
                return txt, is_cipher
    except Exception:
        pass
    # 常见短整型/布尔
    if len(val) == 1:
        return f"int/bool={val[0]} (0x{val[0]:02x})", False
    return f"hex:{val.hex()}", False


def main():
    ap = argparse.ArgumentParser(description="Android MMKV 通用离线解析工具")
    ap.add_argument("file", help="MMKV 文件路径（不含 .crc）")
    ap.add_argument("--contains", default="", help="仅显示键名或值包含该子串的条目（忽略大小写）")
    ap.add_argument("--all-versions", action="store_true", help="显示历史覆盖记录（默认仅显示最新值）")
    ap.add_argument("--max-len", type=int, default=200, help="单条值最大打印长度（默认 200）")
    args = ap.parse_args()

    p = Path(args.file)
    if not p.is_file():
        print(f"[错误] 文件不存在：{p}")
        raise SystemExit(1)

    data = p.read_bytes()
    # 优先尝试 offset=8（含 4 字节序列标记），若解析条数少于 offset=4 则切换
    e8 = try_parse(data, 8)
    e4 = try_parse(data, 4)
    entries = e8 if len(e8) >= len(e4) else e4
    used_off = 8 if len(e8) >= len(e4) else 4

    print(f"=== {p.name} (size={len(data)}, offset={used_off}, total_records={len(entries)}) ===")
    if not args.all_versions:
        latest: dict[str, bytes] = {}
        for k, v in entries:
            latest[k] = v
        items = sorted(latest.items())
    else:
        items = entries

    needle = args.contains.lower()
    shown = 0
    for k, v in items:
        sval, is_cipher = format_value(v)
        if needle and needle not in k.lower() and needle not in sval.lower():
            continue
        shown += 1
        preview = sval.replace("\n", "\\n")
        if len(preview) > args.max_len:
            preview = f"{preview[:args.max_len]}... <共 {len(sval)} 字符>"
        tag = ""
        if is_cipher:
            tag = "  [⚠️ 疑似密文！请用 JADX 反编译对应 APK 查密钥]"
        elif SUSPECT_KEY_RE.search(k):
            tag = "  [★ 敏感键]"
        print(f"  {k} = {preview}{tag}")
    print(f"--- 共显示 {shown} 条 ---")


if __name__ == "__main__":
    main()
