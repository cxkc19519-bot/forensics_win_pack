#!/usr/bin/env python3
"""Extract cryptocurrency address candidates with source offsets and format validation."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import sqlite3

try:
    from .mobile_http_capture import open_snapshot
except ImportError:
    from mobile_http_capture import open_snapshot

ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
BASE58 = re.compile(rb'(?<![A-Za-z0-9])[13T][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])')
EVM = re.compile(rb'(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![A-Za-z0-9])')


def validate_base58(address):
    value = 0
    for char in address:
        value = value * 58 + ALPHABET.index(char)
    raw = b'\0' * (len(address) - len(address.lstrip('1'))) + value.to_bytes((value.bit_length() + 7) // 8, 'big')
    if len(raw) != 25 or hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]:
        return None
    return {0: 'Bitcoin P2PKH', 5: 'Bitcoin P2SH', 65: 'TRON'}.get(raw[0])


def scan(data):
    for match in BASE58.finditer(data):
        address = match[0].decode('ascii')
        network = validate_base58(address)
        if network:
            yield match.start(), address, network, 'Base58Check verified'
    for match in EVM.finditer(data):
        address = match[0].decode('ascii')
        word = address[2:]
        if word != word.lower() and word != word.upper():
            from Crypto.Hash import keccak
            digest = keccak.new(digest_bits=256, data=word.lower().encode()).hexdigest()
            if any(c.isalpha() and (c.isupper() != (int(h, 16) >= 8)) for c, h in zip(word, digest)):
                continue
            quality = 'EIP-55 verified'
        else:
            quality = 'format only (no mixed-case checksum)'
        yield match.start(), address, 'EVM', quality


def sqlite_candidates(path):
    """Search logical SQLite values, retaining the table, column and row identifier."""
    def quoted(name):
        return '"' + name.replace('"', '""') + '"'

    with open_snapshot(path) as conn:
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        for (table,) in tables:
            try:
                cursor = conn.execute(f'SELECT rowid AS __source_rowid__, * FROM {quoted(table)}')
            except sqlite3.Error:
                cursor = conn.execute(f'SELECT * FROM {quoted(table)}')
            with contextlib.closing(cursor):
                for number, row in enumerate(cursor, 1):
                    for column in row.keys():
                        value = row[column]
                        if not isinstance(value, (str, bytes)):
                            continue
                        data = value.encode('utf-8') if isinstance(value, str) else value
                        for offset, address, network, quality in scan(data):
                            yield {'file': str(path), 'table': table, 'column': column, 'rowid': row['__source_rowid__'] if '__source_rowid__' in row.keys() else None, 'row_number': number, 'value_offset': offset, 'address': address, 'network': network, 'validation': quality, 'context': data[max(0, offset - 100):offset + len(address) + 100].decode('utf-8', errors='replace')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, nargs='+', required=True)
    parser.add_argument('--max-file-mb', type=int, default=64)
    parser.add_argument('--limit', type=int, default=100)
    parser.add_argument('--sqlite', action='store_true', help='Scan logical rows in SQLite files including WAL; report table and column provenance')
    args = parser.parse_args()
    count = 0
    for source in args.input:
        paths = [source] if source.is_file() else source.rglob('*')
        for path in paths:
            if not path.is_file() or path.suffix.lower() in {'.apk', '.so', '.dll', '.exe', '.mp4', '.jpg', '.png'}:
                continue
            if path.stat().st_size > args.max_file_mb * 1024 * 1024:
                continue
            if args.sqlite:
                with path.open('rb') as stream:
                    if stream.read(16) != b'SQLite format 3\x00':
                        continue
                with contextlib.closing(sqlite_candidates(path)) as candidates:
                    for item in candidates:
                        print(json.dumps(item, ensure_ascii=False))
                        count += 1
                        if count >= args.limit:
                            return
                continue
            data = path.read_bytes()
            for offset, address, network, quality in scan(data):
                print(json.dumps({'file': str(path), 'offset': offset, 'address': address, 'network': network, 'validation': quality, 'context': data[max(0, offset - 100):offset + len(address) + 100].decode('utf-8', errors='replace')}, ensure_ascii=False))
                count += 1
                if count >= args.limit:
                    return


if __name__ == '__main__':
    main()
