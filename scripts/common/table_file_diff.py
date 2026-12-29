#!/usr/bin/env python3
"""Compare table filename fields with files in explicitly identified groups."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

if __package__:
    from .evidence_receipt import check_vault_scope
else:
    from evidence_receipt import check_vault_scope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rows', type=Path, required=True, help='JSONL logical rows')
    parser.add_argument('--group-field', required=True)
    parser.add_argument('--name-field', required=True)
    parser.add_argument('--group', action='append', required=True, help='Group value=source directory, repeat for all groups')
    parser.add_argument('--suffix', default='.txt')
    parser.add_argument('--require-complete-export', action='store_true')
    args = parser.parse_args()
    groups = {}
    for definition in args.group:
        key, sep, directory = definition.partition('=')
        if not sep or not key or not directory or key in groups or not Path(directory).is_dir():
            parser.error(f'invalid or duplicate group definition: {definition}')
        groups[key] = Path(directory)
    table_rows = defaultdict(Counter)
    try:
        with args.rows.open(encoding='utf-8-sig') as stream:
            for line in stream:
                row = json.loads(line)
                table_rows[str(row[args.group_field])][str(row[args.name_field])] += 1
        result = []
        for key, source in groups.items():
            files = [p for p in source.rglob('*') if p.is_file() and p.suffix.casefold() == args.suffix.casefold()]
            proof = check_vault_scope(source, files, args.suffix, args.require_complete_export)
            disk = Counter(p.name for p in files)
            table = table_rows[key]
            result.append({'group': key, 'source': str(source), 'source_export': proof, 'source_files': len(files),
                           'table_rows': sum(table.values()), 'source_only': sorted(disk.keys() - table.keys()),
                           'table_only': sorted(table.keys() - disk.keys()),
                           'source_duplicate_names': sorted(n for n, c in disk.items() if c > 1),
                           'table_duplicate_names': sorted(n for n, c in table.items() if c > 1)})
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'[INCOMPLETE] {error}\n')
    unmapped = sorted(table_rows.keys() - groups.keys())
    print(json.dumps({'rows': str(args.rows), 'unmapped_table_groups': unmapped, 'groups': result},
                     ensure_ascii=False, indent=2))
    if unmapped or any(row['source_duplicate_names'] or row['table_duplicate_names'] for row in result):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
