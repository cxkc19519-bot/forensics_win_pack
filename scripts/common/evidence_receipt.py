"""Receipts for bounded exports and verification of directory coverage."""
import hashlib
import json
import os
from pathlib import Path
import tempfile

VAULT_RECEIPT = '.vault-export.json'


def write_receipt(path, receipt):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, encoding='utf-8', mode='w', delete=False) as out:
            temp = Path(out.name)
            json.dump(receipt, out, ensure_ascii=False, indent=2)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def digest_file(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_vault_scope(scope, files, suffix, required=False):
    """Prove the chosen scope is complete against its containing vault receipt."""
    scope = scope.resolve()
    directory = scope if scope.is_dir() else scope.parent
    for root in (directory, *directory.parents):
        marker = root / VAULT_RECEIPT
        if marker.is_file():
            break
    else:
        if required:
            raise ValueError('no verified vault export receipt for this scope')
        return None
    receipt = json.loads(marker.read_text(encoding='utf-8'))
    rows = receipt.get('files', [])
    if (receipt.get('format') != 'cryptomator-file-export-v1' or receipt.get('status') != 'complete'
            or receipt.get('expected') != len(rows) or 'exported' not in receipt
            or receipt['exported'] != len(rows)):
        raise ValueError(f'incomplete vault export: {marker}')
    expected = {}
    for row in rows:
        path = (root / row['path']).resolve()
        if not path.is_relative_to(root):
            raise ValueError(f'invalid path in receipt: {row["path"]}')
        if path == scope or (scope.is_dir() and path.is_relative_to(scope) and path.suffix.casefold() == suffix.casefold()):
            expected[path] = row
    actual = {p.resolve() for p in files}
    if not expected or expected.keys() != actual:
        raise ValueError(f'file set mismatch for {scope}: expected={len(expected)}, found={len(actual)}')
    for path, row in expected.items():
        if path.stat().st_size != row['size'] or digest_file(path) != row['sha256']:
            raise ValueError(f'export file no longer matches receipt: {path}')
    return {'receipt': str(marker), 'scope': str(scope), 'verified_files': len(expected),
            'vault_expected_files': receipt['expected']}
