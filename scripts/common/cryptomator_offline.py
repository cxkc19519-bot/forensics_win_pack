#!/usr/bin/env python3
"""Read-only Cryptomator format 8 SIV_GCM vault recovery and extraction.

Format: https://docs.cryptomator.org/security/vault/
Recovery-word dictionary: Cryptomator 1.17.1, resources/i18n/4096words_en.txt.
"""
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import struct
import re
import zipfile
import xml.etree.ElementTree as ET
import zlib

from Crypto.Cipher import AES

if __package__:
    from .evidence_receipt import VAULT_RECEIPT, digest_file, write_receipt
else:
    from evidence_receipt import VAULT_RECEIPT, digest_file, write_receipt


def b64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def recovery_key(phrase, words):
    indices = {w: i for i, w in enumerate(words)}
    tokens = phrase.split()
    if len(tokens) != 44 or len(indices) != 4096:
        raise ValueError('Expected 44 recovery words and the 4096-word dictionary')
    data = b''.join(((indices[a] << 12) | indices[b]).to_bytes(3, 'big') for a, b in zip(tokens[::2], tokens[1::2]))
    if struct.pack('<I', zlib.crc32(data[:64]))[:2] != data[64:]:
        raise ValueError('Recovery key checksum mismatch')
    return data[:64]


def recover_from_document(path, words):
    if path.suffix.casefold() == '.docx':
        with zipfile.ZipFile(path) as archive:
            document = ET.fromstring(archive.read('word/document.xml'))
        text = ' '.join(document.itertext())
    else:
        text = path.read_text(encoding='utf-8-sig')
    tokens = re.findall(r'[a-z]+', text.lower())
    known = set(words)
    for start in range(len(tokens) - 43):
        phrase = tokens[start:start + 44]
        if all(word in known for word in phrase):
            try:
                yield recovery_key(' '.join(phrase), words)
            except ValueError:
                continue


class Vault:
    def __init__(self, root, key):
        self.root = root
        self.enc, self.mac = key[:32], key[32:]
        token = root.joinpath('vault.cryptomator').read_bytes().decode('ascii').strip()
        header, payload, tag = token.split('.')
        alg = json.loads(b64(header))['alg']
        functions = {'HS256': hashlib.sha256, 'HS384': hashlib.sha384, 'HS512': hashlib.sha512}
        if alg not in functions or not hmac.compare_digest(hmac.digest(key, (header + '.' + payload).encode('ascii'), functions[alg]), b64(tag)):
            raise ValueError('Vault configuration authentication failed')
        config = json.loads(b64(payload))
        if config.get('format') != 8 or config.get('cipherCombo') != 'SIV_GCM':
            raise ValueError('Unsupported vault format/cipher suite')

    def directory(self, directory_id):
        cipher = AES.new(self.mac + self.enc, AES.MODE_SIV)
        ciphertext, tag = cipher.encrypt_and_digest(directory_id)
        name = base64.b32encode(hashlib.sha1(tag + ciphertext).digest()).decode('ascii')
        return self.root.joinpath('d', name[:2], name[2:])

    def filename(self, encrypted, directory_id):
        data = b64(encrypted.removesuffix('.c9r'))
        cipher = AES.new(self.mac + self.enc, AES.MODE_SIV)
        cipher.update(directory_id)
        return cipher.decrypt_and_verify(data[16:], data[:16]).decode('utf-8')

    def file(self, path):
        with path.open('rb') as stream:
            header = stream.read(68)
            if len(header) != 68:
                raise ValueError('Truncated file header')
            nonce = header[:12]
            cipher = AES.new(self.enc, AES.MODE_GCM, nonce=nonce)
            plain = cipher.decrypt_and_verify(header[12:52], header[52:])
            key = plain[8:]
            index = 0
            while chunk := stream.read(32768 + 28):
                if len(chunk) < 28:
                    raise ValueError('Truncated encrypted chunk')
                cipher = AES.new(key, AES.MODE_GCM, nonce=chunk[:12])
                cipher.update(struct.pack('>Q', index) + nonce)
                yield cipher.decrypt_and_verify(chunk[12:-16], chunk[-16:])
                index += 1

    def walk(self, directory_id=b'', prefix=(), visited=None):
        visited = set() if visited is None else visited
        if directory_id in visited:
            raise ValueError('Directory ID loop')
        visited.add(directory_id)
        for node in self.directory(directory_id).iterdir():
            if node.name.endswith('.c9s'):
                name = node.joinpath('name.c9s').read_bytes().decode('ascii')
            elif node.name.endswith('.c9r') and node.name != 'dirid.c9r':
                name = node.name
            else:
                continue
            filename = self.filename(name, directory_id)
            if not filename or filename in ('.', '..') or any(c in filename for c in '/\\:\x00'):
                raise ValueError('Unsafe decrypted filename')
            path = prefix + (filename,)
            if node.is_dir():
                marker = node.joinpath('dir.c9r')
                if marker.exists():
                    yield from self.walk(marker.read_bytes(), path, visited)
                    continue
                contents = node.joinpath('contents.c9r')
                if not contents.exists():
                    if node.joinpath('symlink.c9r').exists():
                        continue  # the receipt covers regular files only; never follow vault links
                    raise ValueError(f'Unsupported or incomplete vault node: {node}')
                node = contents
            yield path, node


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', required=True, help='Local vault directory or path within --img')
    parser.add_argument('--img')
    parser.add_argument('--recovery', type=Path, required=True, help='UTF-8 text or DOCX containing recovery words')
    parser.add_argument('--wordlist', type=Path, default=Path(__file__).with_name('cryptomator_words_en.txt'))
    parser.add_argument('--out', type=Path, help='Extract authenticated files; omit for listing')
    parser.add_argument('--max-file-mb', type=int, default=128)
    args = parser.parse_args()
    if args.img:
        from dissect.target import Target
        root = Target.open(args.img).fs.path(args.vault)
    else:
        root = Path(args.vault)
    vault = None
    for key in recover_from_document(args.recovery, args.wordlist.read_text(encoding='ascii').splitlines()):
        try:
            vault = Vault(root, key)
            break
        except ValueError:
            continue
    if vault is None:
        raise SystemExit('No recovery key authenticated the vault configuration')
    if args.out is None:
        for parts, encrypted in vault.walk():
            print(json.dumps({'path': '/'.join(parts), 'encrypted_path': str(encrypted), 'extracted': False}, ensure_ascii=False))
        return

    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error('--out must be empty; use a new directory for each export')
    marker = output / VAULT_RECEIPT
    receipt = {'format': 'cryptomator-file-export-v1', 'status': 'in_progress', 'image': args.img,
               'authenticated_recovery_source': {'path': str(args.recovery.resolve()), 'sha256': digest_file(args.recovery)},
               'vault': args.vault, 'expected': None, 'exported': 0, 'files': []}
    write_receipt(marker, receipt)
    try:
        inventory = list(vault.walk())
        receipt['expected'] = len(inventory)
        write_receipt(marker, receipt)
        for parts, encrypted in inventory:
            if encrypted.stat().st_size > args.max_file_mb * 1024 * 1024:
                raise ValueError('File exceeds extraction limit')
            dest = output.joinpath(*parts)
            if dest == marker or not dest.resolve().is_relative_to(output):
                raise ValueError('Unsafe output path')
            data = b''.join(vault.file(encrypted))
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as out:
                out.write(data)
            receipt['files'].append({'path': '/'.join(parts), 'encrypted_path': str(encrypted),
                                     'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            receipt['exported'] += 1
    except (Exception, KeyboardInterrupt):
        receipt['status'] = 'incomplete'
        write_receipt(marker, receipt)
        raise
    receipt['status'] = 'complete'
    write_receipt(marker, receipt)
    print(f"[COMPLETE] authenticated extracted files={receipt['exported']}/{receipt['expected']} | receipt={marker}", flush=True)


if __name__ == '__main__':
    main()
