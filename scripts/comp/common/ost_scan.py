#!/usr/bin/env python3
"""
100% offline Outlook .ost / .pst scanner & extractor.
Works with zero external dependencies (scans raw UTF-16LE/UTF-8 + embedded zlib streams,
so it also recovers deleted/unallocated fragments). If `pypff` is installed, also supports
--structured to list folders/messages/attachments cleanly.
"""
import argparse
import os
import re
import zlib
from pathlib import Path


def scan_zlib_and_text(data: bytes, keywords: list[str], context: int = 240, max_hits: int = 80):
    hits: list[tuple[str, int, str]] = []
    kw_low = [k.lower() for k in keywords if k]

    def record(src: str, off: int, text: str):
        if len(hits) >= max_hits:
            return
        if not kw_low:
            hits.append((src, off, text[: context * 2]))
            return
        tl = text.lower()
        for kw in kw_low:
            idx = tl.find(kw)
            if idx != -1:
                s = max(0, idx - context)
                e = min(len(text), idx + len(kw) + context)
                snippet = re.sub(r"\s+", " ", text[s:e]).strip()
                hits.append((src, off, snippet))
                break

    # 1. Raw UTF-8 / ASCII printable runs
    if kw_low:
        for kw in kw_low:
            kb = kw.encode("utf-8")
            kb16 = kw.encode("utf-16le")
            # case-insensitive raw byte search for ASCII keywords
            for m in re.finditer(re.escape(kb), data, re.I):
                if len(hits) >= max_hits:
                    break
                off = m.start()
                chunk = data[max(0, off - context) : min(len(data), off + context)]
                txt = chunk.decode("utf-8", errors="ignore")
                txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", " ", txt)
                hits.append(("raw-utf8", off, re.sub(r"\s+", " ", txt).strip()))
            for m in re.finditer(re.escape(kb16), data, re.I):
                if len(hits) >= max_hits:
                    break
                off = m.start()
                chunk = data[max(0, off - context * 2) : min(len(data), off + context * 2)]
                txt = chunk.decode("utf-16le", errors="ignore")
                txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", " ", txt)
                hits.append(("raw-utf16", off, re.sub(r"\s+", " ", txt).strip()))

    # 2. Embedded zlib streams (common in OST HTML/RTF bodies & attachments)
    pos = 0
    n = len(data)
    zlib_ok = 0
    while pos < n and len(hits) < max_hits:
        idx = data.find(b"\x78\x9c", pos)
        if idx == -1:
            break
        pos = idx + 2
        try:
            dobj = zlib.decompressobj()
            out = dobj.decompress(data[idx : idx + 262144], 524288)
            if len(out) >= 24:
                zlib_ok += 1
                # try utf-8 then utf-16le
                txt = out.decode("utf-8", errors="ignore")
                if len(re.findall(r"[A-Za-z0-9\u4e00-\u9fff]", txt)) < len(out) * 0.15:
                    txt16 = out.decode("utf-16le", errors="ignore")
                    if len(re.findall(r"[A-Za-z0-9\u4e00-\u9fff]", txt16)) > len(re.findall(r"[A-Za-z0-9\u4e00-\u9fff]", txt)):
                        txt = txt16
                txt = re.sub(r"<[^>]{1,120}>", " ", txt)
                txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", " ", txt)
                record("zlib", idx, txt)
        except Exception:
            continue

    return hits, zlib_ok


def dump_structured_pypff(ost_path: Path, keywords: list[str], max_msgs: int = 100):
    import pypff  # type: ignore

    pff = pypff.file()
    pff.open(str(ost_path))
    kw_low = [k.lower() for k in keywords if k]
    shown = 0

    def walk(folder, path=""):
        nonlocal shown
        name = folder.name or "(root)"
        cur = f"{path}/{name}" if path else name
        for i in range(folder.number_of_sub_messages):
            if shown >= max_msgs:
                return
            msg = folder.get_sub_message(i)
            subj = msg.subject or ""
            sender = msg.sender_name or ""
            dt = str(msg.delivery_time or msg.client_submit_time or "")
            body = ""
            try:
                body = (msg.plain_text_body or b"").decode("utf-8", errors="ignore")
            except Exception:
                pass
            if not body:
                try:
                    html = (msg.html_body or b"").decode("utf-8", errors="ignore")
                    html = re.sub(r"<(style|script)\b[^>]*>.*?</\1>", " ", html, flags=re.I | re.S)
                    body = re.sub(r"<[^>]+>", " ", html)
                except Exception:
                    pass
            blob = f"{subj} {sender} {body}"
            if kw_low and not any(k in blob.lower() for k in kw_low):
                continue
            shown += 1
            atts = [msg.get_attachment(j).name for j in range(msg.number_of_attachments)] if msg.number_of_attachments else []
            print(f"\n[MSG #{shown}] folder={cur} | time={dt} | from={sender!r} | subject={subj!r} | atts={atts}")
            print("  " + re.sub(r"\s+", " ", body).strip()[:600])
        for i in range(folder.number_of_sub_folders):
            walk(folder.get_sub_folder(i), cur)

    walk(pff.get_root_folder())
    pff.close()
    print(f"\n[pypff] Displayed {shown} messages.")


def main():
    ap = argparse.ArgumentParser(description="Offline Outlook OST/PST scanner (pypff + raw/zlib fallback).")
    ap.add_argument("ost_file", help="Path to .ost or .pst file")
    ap.add_argument("-k", "--keyword", action="append", default=[], help="Keyword(s) to search (repeatable)")
    ap.add_argument("--structured", action="store_true", help="Use pypff structured folder/message walk (if installed)")
    ap.add_argument("--context", type=int, default=220, help="Context chars around each match")
    ap.add_argument("--max-hits", type=int, default=60)
    args = ap.parse_args()

    p = Path(args.ost_file)
    if not p.is_file():
        raise SystemExit(f"File not found: {p}")

    if args.structured:
        try:
            dump_structured_pypff(p, args.keyword, args.max_hits)
            return
        except ImportError:
            print("[!] pypff not installed, falling back to raw+zlib scanner...")

    data = p.read_bytes()
    print(f"[ost_scan] Loaded {p.name} ({len(data):,} bytes), keywords={args.keyword or '(all zlib)'}")
    hits, zlib_ok = scan_zlib_and_text(data, args.keyword, args.context, args.max_hits)
    print(f"[ost_scan] Decompressed {zlib_ok} zlib blocks, found {len(hits)} hits:")
    seen = set()
    for src, off, snip in hits:
        key = snip[:120]
        if key in seen:
            continue
        seen.add(key)
        print(f"  [{src} @ 0x{off:x}] {snip}")


if __name__ == "__main__":
    main()
