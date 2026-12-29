#!/usr/bin/env python3
"""Decode compact/dynamic InnoDB tables with an integer PK and integer or UTF-8 variable fields."""
import argparse
from collections import Counter
import json
import struct
from pathlib import Path

try:
    from .mysql_offline_parse import parse_frm_fields, _walk_innodb_compact_records
except ImportError:
    from mysql_offline_parse import parse_frm_fields, _walk_innodb_compact_records

PAGE = 16384


def external_blob(data, pointer):
    space, page_no, offset, length = struct.unpack('>IIIQ', pointer)
    length &= (1 << 62) - 1
    visited, output = set(), bytearray()
    while len(output) < length:
        if page_no in visited or page_no >= len(data) // PAGE or offset + 8 > PAGE - 8:
            raise ValueError('Invalid BLOB chain')
        visited.add(page_no)
        page = data[page_no * PAGE:(page_no + 1) * PAGE]
        if struct.unpack_from('>H', page, 24)[0] != 10 or struct.unpack_from('>I', page, 34)[0] != space:
            raise ValueError('Unsupported BLOB page type or tablespace')
        size, following = struct.unpack_from('>II', page, offset)
        if not size or offset + 8 + size > PAGE - 8 or len(output) + size > length:
            raise ValueError('BLOB length mismatch')
        output.extend(page[offset + 8:offset + 8 + size])
        page_no, offset = following, 38
    if page_no != 0xffffffff:
        raise ValueError('Unexpected continuation page')
    return bytes(output)


def read_rows(path, fields, index_id, nullable):
    widths = {1: 1, 2: 2, 3: 4, 8: 8, 9: 3}
    blobs = {249, 250, 251, 252}
    var_types = blobs | {15, 253}
    if not fields or fields[0]['tcode'] not in widths or any(f['tcode'] not in widths and f['tcode'] not in var_types for f in fields):
        raise ValueError('Unsupported schema: integer PK and integer, VARCHAR or TEXT fields required')
    data = path.read_bytes()
    if len(data) % PAGE:
        raise ValueError('Tablespace size does not align to 16 KiB pages')
    null_bytes = (nullable + 7) // 8
    seen = set()
    leaf_pages = 0
    for pno in range(len(data) // PAGE):
        page = data[pno * PAGE:(pno + 1) * PAGE]
        if page[24:26] != b'\x45\xbf' or page[64:66] != b'\0\0' or int.from_bytes(page[66:74], 'big') != index_id:
            continue
        leaf_pages += 1
        records = _walk_innodb_compact_records(page)
        if len(records) != struct.unpack_from('>H', page, 54)[0]:
            raise ValueError(f'Incomplete record chain on page {pno}')
        for off, _ in records:
            if page[off - 5] & 0x20:  # delete-marked record
                continue
            if any(page[off - 5 - null_bytes:off - 5]):
                raise ValueError('NULL fields are unsupported in this strict decoder')
            cursor = off - 6 - null_bytes
            pos = off
            row = {}
            for i, f in enumerate(fields):
                tcode = f['tcode']
                if tcode in widths:
                    width = widths[tcode]
                    if pos + width > PAGE - 8:
                        raise ValueError('Integer outside page')
                    n = int.from_bytes(page[pos:pos + width], 'big') ^ (1 << (width * 8 - 1))
                    row[f['name']] = n if n < (1 << (width * 8 - 1)) else n - (1 << (width * 8))
                    pos += width + (13 if i == 0 else 0)
                    continue
                if cursor < 94:
                    raise ValueError('Variable-length field header outside record area')
                length = page[cursor]
                cursor -= 1
                external = False
                if (tcode in blobs or f['flen'] > 255) and length & 0x80:
                    external = bool(length & 0x40)
                    length = ((length & 0x3f) << 8) | page[cursor]
                    cursor -= 1
                if pos + length > PAGE - 8:
                    raise ValueError('Row length outside page')
                content = page[pos:pos + length]
                if external:
                    if len(content) < 20:
                        raise ValueError('Missing external pointer')
                    content = content[:-20] + external_blob(data, content[-20:])
                row[f['name']] = content.decode('utf-8', errors='strict')
                pos += length
            key = row[fields[0]['name']]
            if key in seen:
                raise ValueError('Duplicate clustered key')
            seen.add(key)
            yield row
    if not leaf_pages:
        raise ValueError('No leaf pages for selected index')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ibd', type=Path, required=True)
    parser.add_argument('--frm', type=Path, required=True)
    parser.add_argument('--list-indexes', action='store_true', help='List leaf index IDs and linked record counts')
    parser.add_argument('--index-id', type=int, help='Verified clustered index ID')
    parser.add_argument('--nullable', type=int, help='Number of nullable schema fields; actual NULL records are unsupported')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.list_indexes:
        counts = Counter()
        pages = Counter()
        with args.ibd.open('rb') as file:
            while page := file.read(PAGE):
                if page[24:26] == b'\x45\xbf' and page[64:66] == b'\0\0':
                    index = int.from_bytes(page[66:74], 'big')
                    pages[index] += 1
                    counts[index] += struct.unpack_from('>H', page, 54)[0]
        print(json.dumps({'fields': parse_frm_fields(args.frm), 'leaf_indexes': [{'id': i, 'pages': pages[i], 'records': counts[i]} for i in sorted(pages)]}, ensure_ascii=False, indent=2))
        return
    if args.index_id is None or args.nullable is None or args.out is None or args.nullable < 0:
        parser.error('provide --index-id, nonnegative --nullable and --out for decoding')
    rows = list(read_rows(args.ibd, parse_frm_fields(args.frm), args.index_id, args.nullable))
    with args.out.open('x', encoding='utf-8') as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + '\n')
    print(f'Decoded {len(rows)} unique active clustered records')


if __name__ == '__main__':
    main()
