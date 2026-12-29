#!/usr/bin/env python3
"""Stream evidence-derived candidate lines against traditional ZipCrypto archives."""
import argparse
import struct
import zipfile
import zlib
from pathlib import Path


def verify_candidates(archive_path, candidate_path, encoding='utf-8'):
    with zipfile.ZipFile(archive_path) as archive, Path(archive_path).open('rb') as source:
        entries = [info for info in archive.infolist() if info.flag_bits & 1 and not info.is_dir()]
        if not entries:
            raise ValueError('No encrypted file entries')
        if any(info.compress_type == 99 for info in entries):
            raise ValueError('AES ZIP requires a compatible verifier')
        first = min(entries, key=lambda info: info.compress_size)
        source.seek(first.header_offset)
        local = source.read(30)
        if local[:4] != b'PK\x03\x04':
            raise ValueError('Invalid local ZIP header')
        name_size, extra_size = struct.unpack_from('<HH', local, 26)
        source.seek(name_size + extra_size, 1)
        header = source.read(12)
        check = ((first._raw_time >> 8) if first.flag_bits & 8 else (first.CRC >> 24)) & 255
        with Path(candidate_path).open('r', encoding=encoding, newline='') as candidates:
            for number, line in enumerate(candidates, 1):
                password = line.rstrip('\r\n').encode(encoding)
                if not password or zipfile._ZipDecrypter(password)(header)[-1] != check:
                    continue
                try:
                    with archive.open(first, pwd=password) as stream:
                        while stream.read(1024 * 1024):
                            pass
                    for entry in entries:
                        if entry is first:
                            continue
                        with archive.open(entry, pwd=password) as stream:
                            while stream.read(1024 * 1024):
                                pass
                except (RuntimeError, zipfile.BadZipFile, OSError, EOFError, ValueError, zlib.error):
                    continue
                return number, password, len(entries)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zip', type=Path, required=True)
    parser.add_argument('--candidates', type=Path, required=True)
    parser.add_argument('--encoding', default='utf-8')
    parser.add_argument('--password-output', type=Path)
    args = parser.parse_args()
    result = verify_candidates(args.zip, args.candidates, args.encoding)
    if result is None:
        raise SystemExit('No candidate verified')
    number, password, count = result
    print(f'Verified candidate line {number}; CRC checked {count} encrypted entries')
    if args.password_output:
        with args.password_output.open('xb') as out:
            out.write(password + b'\n')


if __name__ == '__main__':
    main()
