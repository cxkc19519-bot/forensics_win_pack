#!/usr/bin/env python3
"""Inspect PyInstaller CArchive and PYZ module TOC without executing sample code."""
import argparse
import json
import marshal
from pathlib import Path
import struct
import zlib


def read_pyz(data):
    if data[:4] != b'PYZ\0' or len(data) < 12:
        raise ValueError('Invalid PYZ header')
    offset = struct.unpack_from('>I', data, 8)[0]
    if not 12 <= offset < len(data):
        raise ValueError('Invalid PYZ TOC offset')
    # TOC consists of module names and numeric offsets, never code objects.
    table = marshal.loads(data[offset:])
    entries = dict(table)
    for name, (kind, pos, size) in entries.items():
        if not isinstance(name, str) or pos < 0 or size < 0 or pos + size > offset:
            raise ValueError('Invalid module entry')
    return data[4:8].hex(), entries


def find_pyz(data):
    start = 0
    while (start := data.find(b'PYZ\0', start)) >= 0:
        try:
            magic, table = read_pyz(data[start:])
            return start, magic, table
        except (ValueError, TypeError, EOFError, OverflowError):
            start += 4
    raise ValueError('No valid embedded PYZ archive')


def read_carchive(data):
    magic = b'MEI\x0c\x0b\x0a\x0b\x0e'
    cookie = data.rfind(magic)
    if cookie < 0:
        return {}
    for cookie_size in (88, 24):
        if cookie + cookie_size > len(data):
            continue
        _, length, offset, size, version = struct.unpack_from('>8sIIII', data, cookie)
        base = cookie + cookie_size - length
        if base < 0 or base + offset + size > cookie or not size:
            continue
        entries = {}
        pos, end = base + offset, base + offset + size
        while pos + 18 <= end:
            length, start, compressed, uncompressed, flag, kind = struct.unpack_from('>IIIIBc', data, pos)
            if length < 18 or pos + length > end or base + start + compressed > cookie:
                break
            name = data[pos + 18:pos + length].split(b'\0', 1)[0].decode('utf-8', errors='replace')
            entries[name] = (base + start, compressed, uncompressed, flag, kind.decode('ascii', errors='replace'))
            pos += length
        if pos == end:
            return entries
    raise ValueError('Malformed CArchive TOC')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--module', help='Exact module name to extract as raw marshalled bytecode')
    parser.add_argument('--entry', help='Exact CArchive entry name to extract')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    raw = args.input.read_bytes()
    archive = read_carchive(raw)
    start, magic, table = find_pyz(raw)
    print(json.dumps({'offset': start, 'python_magic': magic, 'modules': sorted(table), 'carchive': {name: {'type': value[4], 'size': value[2]} for name, value in archive.items()}}, ensure_ascii=False, indent=2))
    if args.entry:
        if not args.out or args.module:
            parser.error('--entry requires --out and cannot be combined with --module')
        pos, size, expected, flag, _ = archive[args.entry]
        binary = raw[pos:pos + size]
        if flag:
            binary = zlib.decompress(binary)
        if len(binary) != expected:
            raise ValueError('CArchive entry length mismatch')
        with args.out.open('xb') as fp:
            fp.write(binary)
    if args.module:
        if not args.out:
            parser.error('--module requires --out')
        _, pos, size = table[args.module]
        binary = zlib.decompress(raw[start + pos:start + pos + size])
        with args.out.open('xb') as fp:
            fp.write(binary)


if __name__ == '__main__':
    main()
