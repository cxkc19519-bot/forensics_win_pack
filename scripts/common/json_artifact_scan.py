#!/usr/bin/env python3
"""Find structured JSON artifacts by actual content (including extensionless caches)."""
import argparse
import json
from pathlib import Path


def load_json(path, max_bytes):
    if not path.is_file() or not 2 <= path.stat().st_size <= max_bytes:
        return None
    with path.open('rb') as stream:
        head = stream.read(128).lstrip(b'\xef\xbb\xbf \r\n\t')
        if not head.startswith((b'{', b'[')):
            return None
        stream.seek(0)
        try:
            return json.load(stream)
        except (UnicodeError, ValueError, RecursionError):
            return None


def objects(value, pointer=''):
    if isinstance(value, dict):
        yield pointer, value
        for key, element in value.items():
            yield from objects(element, pointer + '/' + key.replace('~', '~0').replace('/', '~1'))
    elif isinstance(value, list):
        for index, element in enumerate(value):
            yield from objects(element, pointer + '/' + str(index))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, nargs='*', default=[])
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--path-contains', action='append', default=[])
    parser.add_argument('--key', action='append', default=[], help='All specified keys must exist directly in a matching object')
    parser.add_argument('--value', help='Exact scalar value for the first --key')
    parser.add_argument('--fields', nargs='+', help='Only report specified fields from each matching object')
    parser.add_argument('--limit', type=int, default=50)
    parser.add_argument('--max-file-mb', type=int, default=8)
    args = parser.parse_args()
    if args.value is not None and not args.key:
        parser.error('--value requires --key')
    paths = []
    for item in args.input:
        paths.extend(item.rglob('*') if item.is_dir() else [item])
    if args.manifest:
        for line in args.manifest.read_text(encoding='utf-8-sig').splitlines():
            _, sep, path = line.partition('\t')
            if sep:
                paths.append(Path(path))
    remaining = args.limit
    for path in dict.fromkeys(paths):
        if any(term.casefold() not in str(path).casefold() for term in args.path_contains):
            continue
        try:
            value = load_json(path, args.max_file_mb * 1024 * 1024)
            if value is None:
                continue
            if not args.key:
                rows = [('', {'root_keys': list(value)[:50] if isinstance(value, dict) else None, 'list_length': len(value) if isinstance(value, list) else None})]
            else:
                rows = ((ptr, obj) for ptr, obj in objects(value) if all(key in obj for key in args.key) and (args.value is None or str(obj[args.key[0]]) == args.value))
            for ptr, obj in rows:
                selected = {key: obj[key] for key in args.fields if key in obj} if args.fields else obj
                print(json.dumps({'file': str(path), 'pointer': ptr, 'data': selected}, ensure_ascii=False))
                remaining -= 1
                if remaining <= 0:
                    return
        except (OSError, RecursionError):
            continue


if __name__ == '__main__':
    main()
