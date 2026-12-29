#!/usr/bin/env python3
"""Read-only SQLite HTTP capture inspection, including HttpCanary body files."""
from __future__ import annotations

import argparse
import contextlib
from collections import Counter
import json
import re
import shutil
import sqlite3
import tempfile
import zlib
from pathlib import Path
from urllib.parse import unquote, urlsplit, parse_qs


@contextlib.contextmanager
def open_snapshot(path: Path):
    """Copy the database and WAL together; SQLite never opens evidence for writing."""
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / 'capture.sqlite'
        shutil.copyfile(path, dst)
        wal = Path(str(path) + '-wal')
        if wal.is_file():
            shutil.copyfile(wal, Path(str(dst) + '-wal'))
        with contextlib.closing(sqlite3.connect(dst)) as conn:
            conn.row_factory = sqlite3.Row
            yield conn


def is_capture(conn):
    columns = {r[1].upper() for r in conn.execute('PRAGMA table_info(HTTP_CAPTURE_RECORD)')}
    return {'APP', 'URL', 'TIME', 'REQ_FILE_PATH', 'RES_FILE_PATH', 'REQ_BODY_OFFSET', 'RES_BODY_OFFSET'} <= columns


def capture_summary(path: Path):
    with open_snapshot(path) as conn:
        if not is_capture(conn):
            return []
        records = [dict(row) for row in conn.execute('SELECT APP, COUNT(*) AS records, MIN(TIME) AS first_time, MAX(TIME) AS last_time FROM HTTP_CAPTURE_RECORD GROUP BY APP ORDER BY records DESC')]
        columns = {row[1].upper() for row in conn.execute('PRAGMA table_info(HTTP_CAPTURE_RECORD)')}
        if 'HOST' in columns:
            hosts = {}
            for row in conn.execute('SELECT APP,HOST,COUNT(*) AS n FROM HTTP_CAPTURE_RECORD WHERE HOST IS NOT NULL GROUP BY APP,HOST ORDER BY n DESC'):
                group = hosts.setdefault(row['APP'], [])
                if len(group) < 4:
                    group.append(row['HOST'])
            for entry in records:
                entry['hosts'] = hosts.get(entry['APP'], [])
        return records


def resolve_body(root: Path, db: Path, raw: str):
    if not raw:
        return None
    path = raw.replace('\\', '/')
    prefixes = {'/storage/emulated/0/': 'media/0/', '/sdcard/': 'media/0/', '/data/user/0/': 'data/', '/data/data/': 'data/'}
    candidates = [root / path.lstrip('/'), db.parent / path]
    for prefix, replacement in prefixes.items():
        if path.startswith(prefix):
            candidates.append(root / (replacement + path[len(prefix):]))
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_relative_to(root) and resolved.is_file():
            return resolved
    return None


def read_body(root, db, row, side, limit):
    path = resolve_body(root, db, row[side + '_FILE_PATH'])
    offset = row[side + '_BODY_OFFSET']
    if path is None or offset is None or not 0 <= offset <= path.stat().st_size:
        return {'available': False, 'path': row[side + '_FILE_PATH'], 'offset': offset}
    with path.open('rb') as stream:
        headers = stream.read(min(offset, 65536)).lower()
        stream.seek(offset)
        data = stream.read(limit + 1)
    truncated = len(data) > limit
    try:
        if data.startswith(b'\x1f\x8b') or b'content-encoding: gzip' in headers:
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, limit + 1)
        elif b'content-encoding: deflate' in headers:
            data = zlib.decompressobj().decompress(data, limit + 1)
    except zlib.error as exc:
        return {'available': True, 'path': str(path), 'offset': offset, 'decode_error': str(exc)}
    text = data[:limit].decode('utf-8', errors='replace')
    return {'available': True, 'path': str(path), 'offset': offset, 'truncated': truncated or len(data) > limit, 'text': text}


def body_fields(value, pattern, pointer='', depth=0):
    """Find scalar fields in JSON and in JSON-encoded nested strings."""
    if depth > 64:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            path = pointer + '/' + key.replace('~', '~0').replace('/', '~1')
            if pattern.search(key) and not isinstance(child, (dict, list)):
                yield {'pointer': path, 'value': child}
            yield from body_fields(child, pattern, path, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from body_fields(child, pattern, pointer + '/' + str(index), depth + 1)
    elif isinstance(value, str) and value.lstrip().startswith(('{', '[')):
        try:
            yield from body_fields(json.loads(value), pattern, pointer, depth + 1)
        except (ValueError, RecursionError):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', type=Path, required=True)
    parser.add_argument('--root', type=Path, help='Extracted Android data root (containing data/ and media/)')
    parser.add_argument('--app', help='Exact package name')
    parser.add_argument('--url-contains', help='Literal substring of URL')
    parser.add_argument('--limit', type=int, default=30)
    parser.add_argument('--body', choices=['req', 'res', 'both'])
    parser.add_argument('--max-body', type=int, default=65536)
    parser.add_argument('--summary', action='store_true')
    parser.add_argument('--query-param', help='Aggregate one decoded URL query parameter across all matching records')
    parser.add_argument('--count', action='store_true', help='Count all matching records without the row limit')
    parser.add_argument('--body-key-regex', help='Find JSON scalar fields by key regex, across matching requests/responses')
    args = parser.parse_args()
    if args.summary:
        print(json.dumps(capture_summary(args.db), ensure_ascii=False, indent=2))
        return
    if args.limit < 1 or args.max_body < 1 or (args.body and not args.root):
        parser.error('positive limits and --root for bodies are required')
    if args.body_key_regex and not args.body:
        parser.error('--body-key-regex requires --body')
    pattern = re.compile(args.body_key_regex, re.I) if args.body_key_regex else None
    with open_snapshot(args.db) as conn:
        if not is_capture(conn):
            parser.error('Unsupported capture schema')
        clauses, params = [], []
        if args.app:
            clauses.append('APP = ?')
            params.append(args.app)
        if args.url_contains:
            clauses.append('instr(URL, ?) > 0')
            params.append(args.url_contains)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        if args.query_param:
            values = Counter()
            total = 0
            for row in conn.execute('SELECT URL FROM HTTP_CAPTURE_RECORD' + where, params):
                total += 1
                try:
                    values.update(parse_qs(urlsplit(row['URL'] or '').query).get(args.query_param, []))
                except ValueError:
                    continue
            print(json.dumps({'matching_records': total, 'distinct_values': len(values), 'values': values}, ensure_ascii=False, indent=2))
            return
        if args.count:
            print(conn.execute('SELECT COUNT(*) FROM HTTP_CAPTURE_RECORD' + where, params).fetchone()[0])
            return
        sql = 'SELECT * FROM HTTP_CAPTURE_RECORD' + where
        query = sql + ' ORDER BY TIME DESC' + ('' if pattern else ' LIMIT ?')
        query_params = params if pattern else (*params, args.limit)
        emitted = 0
        for rec in conn.execute(query, query_params):
            item = {k: rec[k] for k in ('SESSION_ID', 'APP', 'TIME', 'METHOD', 'URL', 'CODE') if k in rec.keys()}
            item['decoded_url'] = unquote(item['URL'] or '')
            if args.body:
                for side in ('REQ', 'RES'):
                    if args.body in (side.lower(), 'both'):
                        item[side.lower()] = read_body(args.root.resolve(), args.db.resolve(), rec, side, args.max_body)
            if pattern:
                matches = []
                for side in ('req', 'res'):
                    body = item.get(side, {})
                    try:
                        value = json.loads(body.get('text', ''))
                    except (ValueError, RecursionError):
                        continue
                    for field in body_fields(value, pattern):
                        matches.append({'side': side, 'path': body['path'], 'offset': body['offset'], **field})
                if not matches:
                    continue
                item.pop('req', None)
                item.pop('res', None)
                item.pop('decoded_url', None)
                item['URL'] = item['URL'].split('?', 1)[0]
                item['fields'] = matches
            print(json.dumps(item, ensure_ascii=False, default=str))
            emitted += 1
            if emitted >= args.limit:
                break


if __name__ == '__main__':
    main()
