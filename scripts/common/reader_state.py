#!/usr/bin/env python3
"""Recover saved book position from a WAL-only Chromium IndexedDB store."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import struct


def _crc_table():
    result = []
    for byte in range(256):
        for _ in range(8):
            byte = (byte >> 1) ^ (0x82f63b78 if byte & 1 else 0)
        result.append(byte)
    return result


CRC_TABLE = _crc_table()


def _masked_crc(data):
    crc = 0xffffffff
    for byte in data:
        crc = CRC_TABLE[(crc ^ byte) & 255] ^ (crc >> 8)
    crc ^= 0xffffffff
    return (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff


def _varint(data, pos):
    value = 0
    for shift in range(0, 64, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('invalid varint')


def _batches(data):
    fragments = None
    for start in range(0, len(data), 32768):
        pos, end = start, min(start + 32768, len(data))
        while pos + 7 <= end:
            crc, length, kind = struct.unpack_from('<IHB', data, pos)
            if not crc and not length and not kind and not any(data[pos:end]):
                break
            pos += 7
            if pos + length > end or kind not in (1, 2, 3, 4):
                raise ValueError('truncated or unsupported LevelDB log record')
            part = data[pos:pos + length]
            pos += length
            if _masked_crc(bytes([kind]) + part) != crc:
                raise ValueError('LevelDB physical record checksum mismatch')
            if kind == 1 and fragments is None:
                yield part
            elif kind == 2 and fragments is None:
                fragments = bytearray(part)
            elif kind in (3, 4) and fragments is not None:
                fragments.extend(part)
                if kind == 4:
                    yield bytes(fragments)
                    fragments = None
            else:
                raise ValueError('unexpected LevelDB fragment order')
        if pos + 7 > end and any(data[pos:end]):
            raise ValueError('nonzero trailing fragment in LevelDB block')
    if fragments is not None:
        raise ValueError('truncated LevelDB logical record')


def _slice(data, pos):
    size, pos = _varint(data, pos)
    if pos + size > len(data):
        raise ValueError('truncated write batch field')
    return data[pos:pos + size], pos + size


def _operations(batch):
    sequence, count = struct.unpack_from('<QI', batch)
    pos = 12
    for i in range(count):
        kind = batch[pos]
        key, pos = _slice(batch, pos + 1)
        if kind == 1:
            value, pos = _slice(batch, pos)
        elif kind == 0:
            value = None
        else:
            raise ValueError('unknown LevelDB write operation')
        yield sequence + i, key, value
    if pos != len(batch):
        raise ValueError('write batch count mismatch')


def _object_store_key(key):
    if not key:
        return False
    prefix = key[0]
    offset = 1 + ((prefix >> 5) + 1) + (((prefix >> 2) & 7) + 1)
    width = (prefix & 3) + 1
    return len(key) > offset + width and int.from_bytes(key[offset:offset + width], 'little') == 1


def _active_logs(directory):
    manifest_name = (directory / 'CURRENT').read_text(encoding='ascii').strip()
    if not re.fullmatch(r'MANIFEST-\d+', manifest_name):
        raise ValueError('invalid LevelDB CURRENT pointer')
    manifest = directory / manifest_name
    if manifest.stat().st_size > 16 * 1024 * 1024:
        raise ValueError('LevelDB manifest exceeds read budget')
    tables = set()
    log_number, previous_log = 0, 0
    for edit in _batches(manifest.read_bytes()):
        pos = 0
        while pos < len(edit):
            tag, pos = _varint(edit, pos)
            if tag == 1:
                _, pos = _slice(edit, pos)
            elif tag in (2, 3, 4, 9):
                number, pos = _varint(edit, pos)
                if tag == 2:
                    log_number = number
                elif tag == 9:
                    previous_log = number
            elif tag == 5:
                _, pos = _varint(edit, pos)
                _, pos = _slice(edit, pos)
            elif tag in (6, 7):
                level, pos = _varint(edit, pos)
                number, pos = _varint(edit, pos)
                if tag == 6:
                    tables.discard((level, number))
                else:
                    tables.add((level, number))
                    _, pos = _varint(edit, pos)
                    _, pos = _slice(edit, pos)
                    _, pos = _slice(edit, pos)
            else:
                raise ValueError('unsupported LevelDB manifest edit')
    if tables or any(directory.glob('*.ldb')) or any(directory.glob('*.sst')):
        raise ValueError('LevelDB has SSTables; this reader requires a WAL-only store')
    available = {int(p.stem): p for p in directory.glob('*.log') if p.stem.isdecimal()}
    if (log_number and log_number not in available) or (previous_log and previous_log not in available):
        raise ValueError('manifest references a missing LevelDB log')
    return [available[n] for n in sorted(available) if n >= log_number or n == previous_log]


def _property(name):
    return b'"' + bytes([len(name)]) + name


def read_position(leveldb, pagination, book_id):
    guid_format = r'[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}'
    if not re.fullmatch(guid_format, book_id):
        raise ValueError('expected book GUID')
    parent = pagination.parent.name
    if re.fullmatch(guid_format, parent) and parent.casefold() != book_id.casefold():
        raise ValueError('pagination belongs to a different book GUID')
    logs = _active_logs(leveldb)
    if not logs:
        raise ValueError('no numbered LevelDB logs')
    active = {}
    for log in logs:
        if log.stat().st_size > 64 * 1024 * 1024:
            raise ValueError('LevelDB log exceeds read budget')
        for batch in _batches(log.read_bytes()):
            for sequence, key, value in _operations(batch):
                if _object_store_key(key) and (key not in active or sequence > active[key][0]):
                    active[key] = (sequence, log, value)
    expected = _property(b'guid') + b'"\x24' + book_id.encode('ascii')
    matches = []
    for key, (sequence, log, value) in active.items():
        if value is None or expected not in value:
            continue
        pos = re.search(re.escape(_property(b'readProgress') + b'o' + _property(b'spineIndex') + b'I'), value)
        if not pos:
            continue
        encoded, end = _varint(value, pos.end())
        chapter = (encoded >> 1) ^ -(encoded & 1)
        tail = value[end:]
        progress_tag = _property(b'progress') + b'N'
        if not tail.startswith(progress_tag):
            continue
        progress, = struct.unpack_from('<d', tail, len(progress_tag))
        tagged_time = _property(b'readProgressUpdateTime') + b'N'
        t = tail.find(tagged_time)
        if t < 0 or not 0 <= progress <= 1 or chapter < 0:
            continue
        ms, = struct.unpack_from('<d', tail, t + len(tagged_time))
        if not math.isfinite(ms) or ms <= 0:
            continue
        matches.append({'sequence': sequence, 'log': str(log), 'key': key.hex(), 'spine_index': chapter,
                        'progress': progress, 'updated_ms': ms})
    if len(matches) != 1:
        raise ValueError(f'expected one active saved book position; found {len(matches)}')
    record = matches[0]
    nav = json.loads(pagination.read_text(encoding='utf-8-sig'))['scrollBarNaviData']
    titles = Counter(title.strip() for row in nav if row['position']['spineIndex'] == record['spine_index']
                     for title in row['titles'] if title.strip())
    record.update(book_id=book_id, pagination=str(pagination), titles=list(titles),
                  updated_utc=datetime.fromtimestamp(record['updated_ms'] / 1000, timezone.utc).isoformat())
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--leveldb', type=Path, required=True, help='complete IndexedDB LevelDB directory')
    parser.add_argument('--pagination', type=Path, required=True, help='the same book’s paginationInfo')
    parser.add_argument('--book-id', help='book GUID (defaults to parent of paginationInfo)')
    args = parser.parse_args()
    try:
        result = read_position(args.leveldb, args.pagination, args.book_id or args.pagination.parent.name)
    except (ValueError, KeyError, OSError, IndexError, struct.error) as error:
        parser.exit(1, f'[NO VERIFIED STATE] {error}\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
