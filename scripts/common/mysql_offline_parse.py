#!/usr/bin/env python3
"""
100% generic, zero-dependency offline MySQL table inspector & searcher.
Supports:
  - Extracting column names/metadata from MySQL 5.x/8.x .frm files (best-effort)
  - Scanning InnoDB (.ibd) 16KB INDEX leaf pages (FIL_PAGE_INDEX=0x45BF) to extract readable UTF-8/ASCII records
  - Scanning MyISAM (.MYD) data files to extract readable UTF-8/ASCII records & Unix timestamp candidates
  - Searching keywords across a single table file or a whole directory of .ibd/.MYD files
  - Exporting extracted records to CSV (--csv out.csv)

Usage:
  python mysql_offline_parse.py --inspect path/to/table.ibd [--frm path/to/table.frm] [--limit 30] [--csv out.csv]
  python mysql_offline_parse.py --inspect path/to/table.MYD [--frm path/to/table.frm] [--limit 30]
  python mysql_offline_parse.py --search "keyword" --input path/to/db_dir_or_file [--limit 30]
"""
from __future__ import annotations

import argparse
import csv
import datetime
import re
import struct
from pathlib import Path

FIL_PAGE_INDEX = 17855  # 0x45BF
INNODB_PAGE_SIZE = 16384
PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\xc2-\xf4][\x20-\x7e\x80-\xbf]{1,200}")


def _parse_frm_type_map(data: bytes, col_names: list[str]) -> dict[str, str]:
    """
    Best-effort extraction of MySQL 5.x .frm field types using the standard 17-byte
    column descriptor array positioned before the packed \\xff-delimited column names.
    """
    type_names = {
        0: "DECIMAL", 1: "TINYINT", 2: "SMALLINT", 3: "INT", 4: "FLOAT",
        5: "DOUBLE", 6: "NULL", 7: "TIMESTAMP", 8: "BIGINT", 9: "MEDIUMINT",
        10: "DATE", 11: "TIME", 12: "DATETIME", 13: "YEAR", 14: "NEWDATE",
        15: "VARCHAR", 16: "BIT", 245: "JSON", 246: "NEWDECIMAL", 247: "ENUM",
        248: "SET", 249: "TINYBLOB/TEXT", 250: "MEDIUMBLOB/TEXT",
        251: "LONGBLOB/TEXT", 252: "BLOB/TEXT", 253: "VARCHAR", 254: "CHAR", 255: "GEOMETRY",
    }
    if not col_names:
        return {}
    # Find the offset of the packed \xff<col0>\xff<col1> name block
    pat = b"\xff" + b"\xff".join(c.encode("ascii", errors="ignore") for c in col_names[:3])
    name_pos = data.find(pat)
    if name_pos == -1:
        return {}
    # In MySQL .frm screen/column metadata, the 17-byte field info array precedes the name block
    n = len(col_names)
    desc_size = 17
    base = name_pos - (n * desc_size)
    if base < 0x100:
        return {}
    out: dict[str, str] = {}
    for i, cname in enumerate(col_names):
        entry = data[base + i * desc_size : base + (i + 1) * desc_size]
        if len(entry) < desc_size:
            break
        tcode = entry[13]
        tname = type_names.get(tcode)
        if tname:
            out[cname] = tname
    # Sanity check: require at least half of columns to map to known MySQL types
    return out if len(out) >= max(2, n // 2) else {}


def parse_frm_fields(frm_path: Path) -> list[dict]:
    """Return ordered list of field dicts {name, tcode, tname, flen, recpos, pflag} from MySQL 5.x .frm."""
    type_names = {
        0: "DECIMAL", 1: "TINYINT", 2: "SMALLINT", 3: "INT", 4: "FLOAT",
        5: "DOUBLE", 6: "NULL", 7: "TIMESTAMP", 8: "BIGINT", 9: "MEDIUMINT",
        10: "DATE", 11: "TIME", 12: "DATETIME", 13: "YEAR", 14: "NEWDATE",
        15: "VARCHAR", 16: "BIT", 245: "JSON", 246: "NEWDECIMAL", 247: "ENUM",
        248: "SET", 249: "TINYBLOB/TEXT", 250: "MEDIUMBLOB/TEXT",
        251: "LONGBLOB/TEXT", 252: "BLOB/TEXT", 253: "VARCHAR", 254: "CHAR", 255: "GEOMETRY",
    }
    if not frm_path.is_file():
        return []
    data = frm_path.read_bytes()
    if len(data) < 64 or data[:2] != b"\xfe\x01":
        return []
    best_m = None
    best_names: list[str] = []
    for m in re.finditer(rb"\xff([a-zA-Z_][a-zA-Z0-9_]{0,63}(?:\xff[a-zA-Z_][a-zA-Z0-9_]{0,63}){2,})", data):
        names = [x.decode("ascii", errors="ignore") for x in m.group(1).split(b"\xff") if x]
        if len(names) > len(best_names):
            best_names = names
            best_m = m
    if not best_m or not best_names:
        return []
    desc_size = 17
    base = best_m.start() - len(best_names) * desc_size
    if base < 0x100:
        return []
    fields: list[dict] = []
    for i, cname in enumerate(best_names):
        e = data[base + i * desc_size : base + (i + 1) * desc_size]
        if len(e) < desc_size:
            break
        tcode = e[13]
        flen = struct.unpack_from("<H", e, 3)[0]
        recpos = e[5] | (e[6] << 8) | (e[7] << 16)
        pflag = struct.unpack_from("<H", e, 8)[0]
        fields.append({
            "name": cname,
            "tcode": tcode,
            "tname": type_names.get(tcode, f"TYPE_{tcode}"),
            "flen": flen,
            "recpos": recpos,
            "pflag": pflag,
            "unireg": e[10],
        })
    return fields


def parse_frm_columns(frm_path: Path) -> list[str]:
    """Best-effort extraction of column names from a MySQL 5.x .frm file."""
    data = frm_path.read_bytes()
    if len(data) < 64 or data[:2] != b"\xfe\x01":
        return []
    best_block: list[str] = []
    for m in re.finditer(rb"\xff([a-zA-Z_][a-zA-Z0-9_]{0,63}(?:\xff[a-zA-Z_][a-zA-Z0-9_]{0,63}){2,})", data):
        names = [x.decode("ascii", errors="ignore") for x in m.group(1).split(b"\xff") if x]
        if len(names) > len(best_block):
            best_block = names
    return best_block


def parse_frm_schema(frm_path: Path) -> tuple[list[str], dict[str, str]]:
    """Return (col_names, {col_name: type_str}) from a MySQL 5.x .frm file."""
    if not frm_path.is_file():
        return [], {}
    data = frm_path.read_bytes()
    if len(data) < 64 or data[:2] != b"\xfe\x01":
        return [], {}
    best_block: list[str] = []
    for m in re.finditer(rb"\xff([a-zA-Z_][a-zA-Z0-9_]{0,63}(?:\xff[a-zA-Z_][a-zA-Z0-9_]{0,63}){2,})", data):
        names = [x.decode("ascii", errors="ignore") for x in m.group(1).split(b"\xff") if x]
        if len(names) > len(best_block):
            best_block = names
    tmap = _parse_frm_type_map(data, best_block) if best_block else {}
    return best_block, tmap


def _fmt_schema(cols: list[str], tmap: dict[str, str]) -> str:
    if not cols:
        return ""
    if not tmap:
        return ", ".join(cols)
    return ", ".join(f"{c}({tmap[c]})" if c in tmap else c for c in cols)


def extract_readable_strings(blob: bytes, min_len: int = 2) -> list[tuple[int, str]]:
    """Extract readable UTF-8 / ASCII runs with byte offsets."""
    out: list[tuple[int, str]] = []
    for m in PRINTABLE_RUN_RE.finditer(blob):
        raw = m.group(0)
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            # Fallback: extract ASCII subset if UTF-8 bytes are misaligned
            s = raw.decode("ascii", errors="ignore")
        s = s.strip()
        if len(s) >= min_len:
            out.append((m.start(), s))
    return out


def scan_timestamps(blob: bytes, min_ts: int = 1577836800, max_ts: int = 1893456000) -> list[tuple[int, int, str]]:
    """Find plausible 4-byte uint32 Unix timestamps (2020-2030) in both BE and LE, skipping ASCII text runs."""
    ascii_mask = [False] * len(blob)
    for m in re.finditer(rb"[\x20-\x7e]{5,}", blob):
        for i in range(m.start(), m.end()):
            ascii_mask[i] = True
    hits: list[tuple[int, int, str]] = []
    n = len(blob)
    tz_bj = datetime.timezone(datetime.timedelta(hours=8))
    for off in range(0, n - 4):
        if sum(ascii_mask[off : off + 4]) >= 3:
            continue
        v_le = struct.unpack_from("<I", blob, off)[0]
        if min_ts <= v_le <= max_ts:
            dt = datetime.datetime.fromtimestamp(v_le, tz=tz_bj).strftime("%Y-%m-%d %H:%M:%S")
            hits.append((off, v_le, f"LE:{dt}+08"))
    return hits


def _walk_innodb_compact_records(page: bytes) -> list[tuple[int, bytes]]:
    """
    Walk InnoDB COMPACT/DYNAMIC record linked list on a 16KB leaf INDEX page
    starting from infimum via 2-byte signed next_record delta, then slice each
    record cleanly up to the NEXT PHYSICAL record offset (never overflowing when
    rows are updated/out-of-order and next_record delta is negative!).
    """
    if len(page) < INNODB_PAGE_SIZE:
        return []
    inf_off = page.find(b"infimum\x00", 80, 128)
    sup_off = page.find(b"supremum", 100, 140)
    if inf_off == -1 or sup_off == -1:
        return []

    rec_offs: list[int] = []
    visited: set[int] = set()
    cur = inf_off
    for _ in range(2000):
        delta = struct.unpack_from(">h", page, cur - 2)[0]
        if delta == 0:
            break
        nxt = cur + delta
        if nxt == sup_off or nxt in visited or nxt < 100 or nxt >= INNODB_PAGE_SIZE - 8:
            break
        visited.add(nxt)
        rec_offs.append(nxt)
        cur = nxt

    if not rec_offs:
        return []

    # Sort physical offsets so every record stops cleanly before the next record's start
    phys_sorted = sorted(rec_offs)
    next_phys_map: dict[int, int] = {}
    for i, off in enumerate(phys_sorted):
        next_phys_map[off] = phys_sorted[i + 1] if i + 1 < len(phys_sorted) else (INNODB_PAGE_SIZE - 8)

    rows: list[tuple[int, bytes]] = []
    for off in rec_offs:
        # Leave small room before next_phys for the next record's header/varlen prefix (~5..16B)
        raw_end = min(next_phys_map[off], off + 512, INNODB_PAGE_SIZE - 8)
        rows.append((off, page[off:raw_end]))
    return rows


def _is_clustered_pk_page(rows: list[tuple[int, bytes]], pk_width: int = 4) -> bool:
    """Heuristic: integer PK followed by 6-byte TRX_ID (high bytes mostly 0x00)."""
    if not rows:
        return False
    checks = 0
    hits = 0
    for _, rb in rows[:8]:
        if len(rb) >= pk_width + 6:
            checks += 1
            trx_hi = rb[pk_width:pk_width + 3]
            if trx_hi == b"\x00\x00\x00":
                hits += 1
    return checks > 0 and hits == checks


def _integer_pk_width(frm_cols: list[str], tmap: dict[str, str] | None) -> int:
    if frm_cols and (tmap or {}).get(frm_cols[0]) == "BIGINT":
        return 8
    return 4


def _integer_pk_hint(row: bytes, width: int) -> int:
    return int.from_bytes(row[:width], "big") & ((1 << (width * 8 - 1)) - 1)


def inspect_ibd(path: Path, frm_cols: list[str], limit: int, tmap: dict[str, str] | None = None, emit: bool = True) -> list[dict]:
    data = path.read_bytes()
    n_pages = len(data) // INNODB_PAGE_SIZE
    leaf_pages = 0
    records: list[dict] = []
    pk_width = _integer_pk_width(frm_cols, tmap)

    if emit:
        print(f"=== InnoDB IBD: {path.name} ({len(data):,} B, {n_pages} pages) ===")
    if emit and frm_cols:
        print(f"Columns ({len(frm_cols)} from .frm): {_fmt_schema(frm_cols, tmap or {})}")

    for pno in range(n_pages):
        page = data[pno * INNODB_PAGE_SIZE : (pno + 1) * INNODB_PAGE_SIZE]
        if len(page) < 128:
            continue
        page_type = struct.unpack_from(">H", page, 24)[0]
        if page_type != FIL_PAGE_INDEX:
            continue
        page_level = struct.unpack_from(">H", page, 38 + 26)[0]
        if page_level != 0:
            continue
        leaf_pages += 1

        chain_rows = _walk_innodb_compact_records(page)
        if chain_rows:
            is_pk_page = _is_clustered_pk_page(chain_rows, pk_width)
            idx_kind = "PK" if is_pk_page else "SEC"
            for r_off, r_bytes in chain_rows:
                data_offset = pk_width + 13
                payload = r_bytes[data_offset:] if (is_pk_page and len(r_bytes) > data_offset) else r_bytes
                runs = [s for _, s in extract_readable_strings(payload, min_len=2) if s not in ("infimum", "supremum")]
                pk_cand = None
                trx_hex = ""
                if is_pk_page and len(r_bytes) >= pk_width + 6:
                    pk_cand = _integer_pk_hint(r_bytes, pk_width)
                    trx_hex = r_bytes[pk_width:pk_width + 6].hex()
                if runs:
                    ts_tags = []
                    tz_bj = datetime.timezone(datetime.timedelta(hours=8))
                    # Scan BE 4-byte Unix timestamps (2017-2030) in clustered row payload, skipping ASCII runs
                    if is_pk_page and len(payload) >= 4:
                        asc_mask = [False] * len(payload)
                        for am in re.finditer(rb"[\x20-\x7e]{5,}", payload):
                            for ai in range(am.start(), am.end()):
                                asc_mask[ai] = True
                        for ti in range(0, len(payload) - 3):
                            if sum(asc_mask[ti : ti + 4]) >= 3:
                                continue
                            tv = struct.unpack_from(">I", payload, ti)[0]
                            if 1483228800 <= tv <= 1893456000:
                                dt_s = datetime.datetime.fromtimestamp(tv, tz=tz_bj).strftime("%Y-%m-%d %H:%M")
                                if dt_s not in ts_tags:
                                    ts_tags.append(dt_s)
                                    if len(ts_tags) >= 2:
                                        break
                    records.append({
                        "page": pno,
                        "kind": idx_kind,
                        "offset": pno * INNODB_PAGE_SIZE + r_off,
                        "pk_hint": pk_cand,
                        "trx": trx_hex,
                        "ts": ts_tags,
                        "strings": runs[:30],
                    })
        else:
            body = page[120 : INNODB_PAGE_SIZE - 8].rstrip(b"\x00")
            if not body:
                continue
            vals = [s for _, s in extract_readable_strings(body, min_len=2) if s not in ("infimum", "supremum")]
            if vals:
                records.append({"page": pno, "kind": "RAW", "offset": pno * INNODB_PAGE_SIZE + 120, "pk_hint": None, "trx": "", "strings": vals[:40]})

    # Print PK (clustered) rows first so secondary index pages never bury real records
    records.sort(key=lambda r: (0 if r.get("kind") == "PK" else 1, r["page"], r.get("pk_hint") or 0))
    pk_cnt = sum(1 for r in records if r.get("kind") == "PK")
    sec_cnt = sum(1 for r in records if r.get("kind") == "SEC")
    if emit:
        print(f"Leaf INDEX pages: {leaf_pages} | Rows: {len(records)} (clustered PK={pk_cnt}, secondary={sec_cnt})")
        print("Note: InnoDB stores integers big-endian (>I/>Q); use --lookup-id <id> to check active vs delete-marked rows.")
    for r in records[:limit] if emit else []:
        pk_s = f" pk={r['pk_hint']}" if r.get("pk_hint") is not None else ""
        trx_s = f" trx={r['trx']}" if r.get("trx") else ""
        ts_s = f" ts={','.join(r['ts'])}" if r.get("ts") else ""
        joined = " | ".join(r["strings"])
        print(f"  [{r['kind']} p={r['page']} off=0x{r['offset']:x}{pk_s}{trx_s}{ts_s}] {joined[:280]}")
    return records


def correlate_ibd(directory: Path, max_bytes: int = 32 * 1024 * 1024, limit: int = 20) -> list[str]:
    """Find cross-table email candidates using standalone readable values as anchors.

    InnoDB string carving may concatenate fields, so matching a substring is a
    lead for verification, rather than proof of a decoded column value.
    """
    email_pattern = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
    rows: list[tuple[Path, dict]] = []
    anchors: set[str] = set()
    used_bytes = 0
    for path in sorted(directory.glob("*.ibd")):
        try:
            size = path.stat().st_size
            if size > 8 * 1024 * 1024 or used_bytes + size > max_bytes:
                continue
            used_bytes += size
            cols, types = parse_frm_schema(path.with_suffix(".frm"))
            for row in inspect_ibd(path, cols, 0, types, emit=False):
                rows.append((path, row))
                anchors.update(s.casefold() for s in row["strings"] if email_pattern.fullmatch(s))
        except OSError:
            continue
    matches: list[str] = []
    for anchor in sorted(anchors):
        hits = [(path, row) for path, row in rows if any(anchor in s.casefold() for s in row["strings"])]
        if len({path for path, _ in hits}) < 2:
            continue
        lines = [f"[跨表邮箱候选] {anchor}"]
        for path, row in hits[:12]:
            key = f" pk={row['pk_hint']}" if row.get("pk_hint") is not None else ""
            trx = f" trx={row['trx']}" if row.get("trx") else ""
            lines.append(f"  {path.name} [{row['kind']} off=0x{row['offset']:x}{key}{trx}]")
        matches.append("\n".join(lines))
        if len(matches) >= limit:
            break
    return matches


def lookup_ibd_id(path: Path, key: int) -> list[str]:
    """Check a numeric ID against linked clustered rows and possible off-chain remnants."""
    cols, types = parse_frm_schema(path.with_suffix(".frm"))
    if not cols or types.get(cols[0]) not in {"INT", "BIGINT"}:
        return [f"{path.name}: integer leading column schema not established"]
    width = _integer_pk_width(cols, types)
    if not 0 <= key < (1 << (width * 8 - 1)):
        return [f"{path.name}: ID outside supported integer range"]
    data = path.read_bytes()
    patterns = [key.to_bytes(width, "big"), (key | (1 << (width * 8 - 1))).to_bytes(width, "big")]
    out: list[str] = []
    for pno in range(len(data) // INNODB_PAGE_SIZE):
        page = data[pno * INNODB_PAGE_SIZE:(pno + 1) * INNODB_PAGE_SIZE]
        if struct.unpack_from(">H", page, 24)[0] != FIL_PAGE_INDEX or struct.unpack_from(">H", page, 64)[0] != 0:
            continue
        rows = _walk_innodb_compact_records(page)
        if not _is_clustered_pk_page(rows, width):
            continue
        linked = {off for off, _ in rows}
        for off, row in rows:
            if _integer_pk_hint(row, width) == key:
                runs = " | ".join(s for _, s in extract_readable_strings(row[width + 13:], min_len=3))
                out.append(f"{path.name} [LINKED PK={key} off=0x{pno * INNODB_PAGE_SIZE + off:x}] {runs[:280]}")
        for pattern in patterns:
            for match in re.finditer(re.escape(pattern), page):
                off = match.start()
                if off in linked or off < 120 or off + width + 13 >= len(page):
                    continue
                if page[off - 3] & 7 or page[off + width:off + width + 3] != b"\x00\x00\x00" or not page[off - 5] & 0x20:
                    continue
                following = min((o for o in linked if o > off), default=len(page) - 8)
                row = page[off + width + 13:min(following, off + 180)]
                runs = " | ".join(s for _, s in extract_readable_strings(row, min_len=3))
                if runs:
                    out.append(f"{path.name} [OFF-CHAIN DELETE-MARKED CANDIDATE PK={key} off=0x{pno * INNODB_PAGE_SIZE + off:x}] {runs[:280]}")
    if not any("[LINKED PK=" in line for line in out):
        out.insert(0, f"{path.name}: no matching PK={key} on detected linked clustered leaf rows")
    return out


def _read_myisam_dynamic_records(data: bytes, max_records: int = 500) -> list[tuple[int, int, bytes]]:
    """
    Reassemble MyISAM dynamic record blocks (mi_dynrec.c block types 1..12).
    Returns list of (start_offset, total_len, reassembled_payload).
    Properly follows split/continuation chains (e.g. type 0x05 -> 0x09/0x0b).
    """
    n = len(data)
    out: list[tuple[int, int, bytes]] = []
    pos = 0
    while pos < n and len(out) < max_records:
        btype = data[pos]
        if btype == 0:
            break
        hdr_len = 0
        total_len = 0
        part_len = 0
        unused = 0
        next_pos = -1

        if btype in (1, 3):  # small unsplit record: 1B + 2B len + 1B unused
            if pos + 4 > n:
                break
            hdr_len = 4
            total_len = part_len = struct.unpack_from(">H", data, pos + 1)[0]
            unused = data[pos + 3]
        elif btype in (2, 4):  # unsplit record: 1B + 3B len + 1B unused
            if pos + 5 > n:
                break
            hdr_len = 5
            total_len = part_len = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
            unused = data[pos + 4]
        elif btype == 5:  # split start: 1B + 2B total + 2B part + 8B next
            if pos + 13 > n:
                break
            hdr_len = 13
            total_len = struct.unpack_from(">H", data, pos + 1)[0]
            part_len = struct.unpack_from(">H", data, pos + 3)[0]
            next_pos = struct.unpack_from(">Q", data, pos + 5)[0]
        elif btype == 6:  # split start: 1B + 3B total + 2B part + 8B next
            if pos + 14 > n:
                break
            hdr_len = 14
            total_len = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
            part_len = struct.unpack_from(">H", data, pos + 4)[0]
            next_pos = struct.unpack_from(">Q", data, pos + 6)[0]
        elif btype == 7:  # deleted/split variant: 1B + 2B total + 3B part + 8B next
            if pos + 14 > n:
                break
            hdr_len = 14
            total_len = struct.unpack_from(">H", data, pos + 1)[0]
            part_len = (data[pos + 3] << 16) | (data[pos + 4] << 8) | data[pos + 5]
            next_pos = struct.unpack_from(">Q", data, pos + 6)[0]
        else:
            # Continuation / deleted / unknown block type; stop linear scan of heads
            break

        if total_len <= 0 or part_len <= 0 or pos + hdr_len + part_len > n:
            break

        buf = bytearray(data[pos + hdr_len : pos + hdr_len + part_len])
        block_end = pos + hdr_len + part_len + unused
        cur_next = next_pos
        visited = {pos}
        ok = True
        for _ in range(32):
            if len(buf) >= total_len or cur_next < 0:
                break
            if cur_next in visited or cur_next >= n:
                ok = False
                break
            visited.add(cur_next)
            ct = data[cur_next]
            if ct == 9 and cur_next + 4 <= n:
                chdr, clen, cunused, cnext = 4, struct.unpack_from(">H", data, cur_next + 1)[0], data[cur_next + 3], -1
            elif ct == 10 and cur_next + 5 <= n:
                chdr = 5
                clen = (data[cur_next + 1] << 16) | (data[cur_next + 2] << 8) | data[cur_next + 3]
                cunused, cnext = data[cur_next + 4], -1
            elif ct == 11 and cur_next + 11 <= n:
                chdr, clen, cunused = 11, struct.unpack_from(">H", data, cur_next + 1)[0], 0
                cnext = struct.unpack_from(">Q", data, cur_next + 3)[0]
            elif ct == 12 and cur_next + 12 <= n:
                chdr = 12
                clen = (data[cur_next + 1] << 16) | (data[cur_next + 2] << 8) | data[cur_next + 3]
                cunused = 0
                cnext = struct.unpack_from(">Q", data, cur_next + 4)[0]
            else:
                ok = False
                break
            if cur_next + chdr + clen > n:
                ok = False
                break
            buf.extend(data[cur_next + chdr : cur_next + chdr + clen])
            cur_next = cnext

        if ok and len(buf) == total_len:
            out.append((pos, total_len, bytes(buf)))
            pos = max(block_end, pos + hdr_len + part_len)
        else:
            break
    return out


def _decode_myisam_dynamic_row(payload: bytes, fields: list[dict]) -> dict[str, str] | None:
    """
    Best-effort column-by-column decoder for a single reassembled MyISAM dynamic record
    guided by .frm field descriptors. Only succeeds when fields consume the record cleanly.
    """
    if not fields or len(payload) < 2:
        return None
    tz_bj = datetime.timezone(datetime.timedelta(hours=8))

    def _attempt(start_off: int, idx: int, acc: dict[str, str]) -> dict[str, str] | None:
        if idx == len(fields):
            return acc if start_off == len(payload) else None
        f = fields[idx]
        tc = f["tcode"]
        name = f["name"]
        flen = f["flen"]
        if start_off > len(payload):
            return None

        # Fixed-width numeric types
        fixed_map = {1: ("<b", 1), 2: ("<h", 2), 3: ("<i", 4), 4: ("<f", 4), 5: ("<d", 8), 7: ("<I", 4), 8: ("<q", 8)}
        if tc in fixed_map:
            fmt, sz = fixed_map[tc]
            if start_off + sz > len(payload):
                return None
            val = struct.unpack_from(fmt, payload, start_off)[0]
            if tc in (3, 7):
                uval = struct.unpack_from("<I", payload, start_off)[0]
                if 1577836800 <= uval <= 1893456000:
                    dt_s = datetime.datetime.fromtimestamp(uval, tz=tz_bj).strftime("%Y-%m-%d %H:%M:%S+08")
                    acc[name] = f"{uval} ({dt_s})"
                else:
                    acc[name] = str(val)
            elif tc == 4:
                acc[name] = f"{val:g}"
            else:
                acc[name] = str(val)
            return _attempt(start_off + sz, idx + 1, acc)

        if tc == 9:  # MEDIUMINT (3B LE)
            if start_off + 3 > len(payload):
                return None
            b0, b1, b2 = payload[start_off : start_off + 3]
            acc[name] = str(b0 | (b1 << 8) | (b2 << 16))
            return _attempt(start_off + 3, idx + 1, acc)

        if tc in (15, 253, 254):  # VARCHAR / CHAR (dynamic length-prefixed)
            plen = 1 if flen <= 255 else 2
            if start_off + plen > len(payload):
                return None
            slen = payload[start_off] if plen == 1 else struct.unpack_from("<H", payload, start_off)[0]
            if slen > flen and flen > 0:
                return None
            if start_off + plen + slen > len(payload):
                return None
            raw_s = payload[start_off + plen : start_off + plen + slen]
            try:
                txt = raw_s.decode("utf-8")
            except UnicodeDecodeError:
                return None
            # Reject control characters that indicate misalignment
            if any(ord(ch) < 32 and ch not in ("\t", "\n", "\r") for ch in txt):
                return None
            acc[name] = txt
            return _attempt(start_off + plen + slen, idx + 1, acc)

        if tc in (249, 250, 251, 252):  # BLOB / TEXT (nullable/omitted or length-prefixed)
            # Option A: field was NULL/omitted via flag bitmap in dynamic record header
            a_acc = dict(acc)
            a_acc[name] = "(NULL/empty)"
            res_a = _attempt(start_off, idx + 1, a_acc)
            if res_a is not None:
                return res_a
            # Option B: inline length-prefixed bytes
            plen = {249: 1, 252: 2, 250: 3, 251: 4}[tc]
            if start_off + plen <= len(payload):
                blen = int.from_bytes(payload[start_off : start_off + plen], "little")
                if start_off + plen + blen <= len(payload):
                    raw_b = payload[start_off + plen : start_off + plen + blen]
                    b_acc = dict(acc)
                    b_acc[name] = raw_b.decode("utf-8", errors="replace")
                    res_b = _attempt(start_off + plen + blen, idx + 1, b_acc)
                    if res_b is not None:
                        return res_b
            return None

        return None

    # Try typical MyISAM dynamic header flag byte counts (1..6 bytes)
    for flag_len in range(1, min(7, len(payload))):
        decoded = _attempt(flag_len, 0, {})
        if decoded is not None:
            return decoded
    return None


def inspect_myd(path: Path, frm_cols: list[str], limit: int, tmap: dict[str, str] | None = None, frm_fields: list[dict] | None = None) -> list[dict]:
    data = path.read_bytes()
    print(f"=== MyISAM MYD: {path.name} ({len(data):,} B) ===")
    if frm_cols:
        print(f"Columns ({len(frm_cols)} from .frm): {_fmt_schema(frm_cols, tmap or {})}")

    records: list[dict] = []
    dyn_recs = _read_myisam_dynamic_records(data, max_records=max(limit, 50))
    if dyn_recs and frm_fields:
        decoded_cnt = 0
        print(f"MyISAM dynamic record blocks reassembled: {len(dyn_recs)}")
        for r_off, r_len, payload in dyn_recs[:limit]:
            row = _decode_myisam_dynamic_row(payload, frm_fields)
            if row is not None:
                decoded_cnt += 1
                kv = " | ".join(f"{k}={v}" for k, v in row.items())
                print(f"  [ROW off=0x{r_off:x} len={r_len}] {kv}")
                records.append({"page": 0, "offset": r_off, "strings": [f"{k}={v}" for k, v in row.items()]})
        if decoded_cnt > 0:
            return records

    runs = extract_readable_strings(data, min_len=2)
    print(f"Readable string runs: {len(runs)}")
    for off, s in runs[:limit]:
        print(f"  [off={off} / 0x{off:x}] {s[:200]}")
        records.append({"page": 0, "offset": off, "strings": [s]})

    if len(data) <= 4096:
        ts_hits = scan_timestamps(data)
        if ts_hits:
            print(f"Plausible Unix timestamps (2020-2030, UTC+8) in small MYD ({len(ts_hits)} hits, top 20):")
            for off, val, label in ts_hits[:20]:
                print(f"  [off={off} / 0x{off:x}] {val} (0x{val:08x}) -> {label}")
    return records


def search_target(target: Path, keyword: str, limit: int) -> None:
    kw_b = keyword.encode("utf-8")
    kw_re = re.compile(re.escape(kw_b), re.I)
    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for ext in ("*.ibd", "*.MYD", "*.myd", "*.frm"):
            files.extend(sorted(target.rglob(ext)))
    total_hits = 0
    for f in files:
        try:
            data = f.read_bytes()
        except Exception:
            continue
        for m in kw_re.finditer(data):
            s = max(0, m.start() - 60)
            e = min(len(data), m.end() + 80)
            ctx = data[s:e].replace(b"\x00", b".").decode("utf-8", errors="replace")
            print(f"[HIT] {f.name} @ off={m.start()} (0x{m.start():x}): {ctx}")
            total_hits += 1
            if total_hits >= limit:
                print(f"... reached limit ({limit})")
                return
    print(f"Total hits: {total_hits} across {len(files)} file(s)")


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline MySQL .frm/.ibd/.MYD inspector & searcher")
    ap.add_argument("--inspect", default="", help="Path to .ibd or .MYD file to inspect")
    ap.add_argument("--frm", default="", help="Optional .frm file path for column names (auto-detected if same stem)")
    ap.add_argument("--search", default="", help="Keyword to search (UTF-8, case-insensitive)")
    ap.add_argument("--input", default=".", help="File or directory for --search")
    ap.add_argument("--limit", type=int, default=30, help="Max records/hits to print")
    ap.add_argument("--csv", default="", help="Optional output CSV path for --inspect")
    ap.add_argument("--correlate", action="store_true", help="Find shared identity candidates across .ibd tables in --input directory")
    ap.add_argument("--lookup-id", type=int, help="Look up an integer primary-key candidate in --inspect IBD, including marked off-chain remnants")
    args = ap.parse_args()

    if args.correlate:
        for match in correlate_ibd(Path(args.input).expanduser(), limit=args.limit):
            print(match)
        return

    if args.lookup_id is not None:
        if not args.inspect or Path(args.inspect).suffix.lower() != ".ibd":
            ap.error("--lookup-id requires --inspect <table.ibd>")
        for line in lookup_ibd_id(Path(args.inspect).expanduser(), args.lookup_id):
            print(line)
        return

    if args.search:
        search_target(Path(args.input).expanduser(), args.search, args.limit)
        return

    if not args.inspect:
        ap.error("Provide either --inspect <file> or --search <keyword> --input <dir|file>")

    p = Path(args.inspect).expanduser()
    if p.is_dir():
        tbl_files = sorted(
            [f for f in p.iterdir() if f.is_file() and f.suffix.lower() in (".ibd", ".myd")]
        )
        if not tbl_files:
            raise SystemExit(f"[ERR] No .ibd/.MYD files found in directory: {p}")
        print(f"=== Directory Overview: {p} ({len(tbl_files)} tables) ===")
        per_limit = min(args.limit, 5)
        for tf in tbl_files:
            frm_p = tf.with_suffix(".frm")
            cols, tmap = parse_frm_schema(frm_p)
            if tf.suffix.lower() == ".ibd":
                inspect_ibd(tf, cols, per_limit, tmap)
            else:
                inspect_myd(tf, cols, per_limit, tmap, frm_fields=parse_frm_fields(frm_p))
            print()
        return

    if not p.is_file():
        raise SystemExit(f"[ERR] File not found: {p}")

    frm_path = Path(args.frm).expanduser() if args.frm else p.with_suffix(".frm")
    frm_cols, tmap = parse_frm_schema(frm_path)

    suf = p.suffix.lower()
    if suf == ".ibd":
        records = inspect_ibd(p, frm_cols, args.limit, tmap)
    elif suf == ".myd":
        records = inspect_myd(p, frm_cols, args.limit, tmap, frm_fields=parse_frm_fields(frm_path))
    elif suf == ".frm":
        cols, tm = parse_frm_schema(p)
        print(f"=== MySQL FRM: {p.name} ({p.stat().st_size:,} B) ===")
        print(f"Columns ({len(cols)}): {_fmt_schema(cols, tm)}")
        return
    else:
        raise SystemExit(f"[ERR] Unsupported suffix: {p.suffix} (use .ibd, .MYD, .frm, or directory)")

    if args.csv and records:
        out_csv = Path(args.csv).expanduser()
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        with out_csv.open("w", newline="", encoding="utf-8") as cf:
            w = csv.writer(cf)
            w.writerow(["page", "offset", "strings_joined", "kind", "pk_hint", "trx"])
            for r in records:
                w.writerow([r["page"], r["offset"], " | ".join(r["strings"]),
                            r.get("kind", ""), r.get("pk_hint", ""), r.get("trx", "")])
        print(f"[OK] Saved {len(records)} entries -> {out_csv}")


if __name__ == "__main__":
    main()
