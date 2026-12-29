#!/usr/bin/env python3
"""Count Han ideographs and compare equal-length matched text files."""
import argparse
from collections import Counter
import json
from pathlib import Path
import unicodedata

if __package__:
    from .evidence_receipt import check_vault_scope
else:
    from evidence_receipt import check_vault_scope


def is_han(ch):
    return unicodedata.name(ch, '').startswith(('CJK UNIFIED IDEOGRAPH-', 'CJK COMPATIBILITY IDEOGRAPH-'))


def count_han(text):
    return sum(map(is_han, text))


def collect(path, suffix):
    return {p.relative_to(path).as_posix(): p for p in path.rglob('*') if p.is_file() and p.suffix.casefold() == suffix.casefold()}


def compare(source, target, encoding, suffix):
    a, b = collect(source, suffix), collect(target, suffix)
    mappings, files, unaligned = Counter(), [], []
    for name in sorted(a.keys() & b.keys()):
        original = a[name].read_text(encoding=encoding)
        modified = b[name].read_text(encoding=encoding)
        if len(original) != len(modified):
            unaligned.append(name)
            continue
        changes = Counter((x, y) for x, y in zip(original, modified) if x != y and is_han(x))
        mappings.update(changes)
        files.append({'file': name, 'han': count_han(original), 'replaced_han': sum(changes.values()), 'other_changes': sum(x != y and not is_han(x) for x, y in zip(original, modified))})
    return {'files': files, 'source_only': sorted(a.keys() - b.keys()), 'target_only': sorted(b.keys() - a.keys()), 'unaligned': unaligned, 'mappings': [{'from': x, 'to': y, 'count': n} for (x, y), n in mappings.most_common()], 'distinct_source_han': len({x for x, _ in mappings}), 'complete': not (unaligned or a.keys() != b.keys())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--target', type=Path)
    parser.add_argument('--encoding', default='utf-8-sig')
    parser.add_argument('--suffix', default='.txt')
    parser.add_argument('--require-complete-export', action='store_true', help='Require authenticated Cryptomator export coverage')
    args = parser.parse_args()
    paths = [args.source] if args.source.is_file() else list(collect(args.source, args.suffix).values())
    if not args.source.exists() or (args.target and (not args.source.is_dir() or not args.target.is_dir())):
        parser.error('source must exist; comparison requires two existing directories')
    try:
        proof = check_vault_scope(args.source, paths, args.suffix, args.require_complete_export)
        if args.target:
            target_paths = list(collect(args.target, args.suffix).values())
            target_proof = check_vault_scope(args.target, target_paths, args.suffix, args.require_complete_export)
    except (OSError, ValueError) as error:
        parser.exit(1, f'[INCOMPLETE] {error}\n')
    if args.target:
        result = compare(args.source, args.target, args.encoding, args.suffix)
        result['target_export'] = target_proof
    else:
        result = {'files': len(paths), 'han': sum(count_han(p.read_text(encoding=args.encoding)) for p in paths)}
    result['source_export'] = proof
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
