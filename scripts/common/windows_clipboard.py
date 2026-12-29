#!/usr/bin/env python3
"""Recover Windows clipboard text with classic DPAPI-backed local CMS protection, in place."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from Crypto.Hash import MD4
from dissect.target import Target
from dissect.target.plugins.os.windows.credential.credhist import CredHistFile
from dissect.target.plugins.os.windows.dpapi.blob import Blob
from dissect.target.plugins.os.windows.dpapi.master_key import MasterKeyFile


def _tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("Truncated DER tag")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        width = length & 0x7f
        if not 1 <= width <= 4 or offset + width > len(data):
            raise ValueError("Unsupported DER length")
        length = int.from_bytes(data[offset:offset + width], "big")
        offset += width
    if offset + length > len(data):
        raise ValueError("Truncated DER payload")
    return tag, data[offset:offset + length], offset + length


def _children(data: bytes) -> list[tuple[int, bytes]]:
    out = []
    offset = 0
    while offset < len(data):
        tag, value, offset = _tlv(data, offset)
        out.append((tag, value))
    return out


def parse_clipboard_cms(data: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Return classic DPAPI blob, AES-wrapped content key, GCM nonce and ciphertext/tag."""
    tag, content, end = _tlv(data)
    if tag != 0x30:
        raise ValueError("Clipboard protection is not a CMS sequence")
    outer = _children(content)
    if outer[0] != (6, bytes.fromhex("2a864886f70d010703")) or outer[1][0] != 0xa0:
        raise ValueError("Unsupported CMS content type")
    envelope = _children(_tlv(outer[1][1])[1])
    if envelope[1][0] != 0x31:
        raise ValueError("Unsupported CMS recipient structure")
    recipients = _children(envelope[1][1])
    if len(recipients) != 1 or recipients[0][0] != 0xa2:
        raise ValueError("Only a single local DPAPI KEK recipient is supported")
    recipient = _children(recipients[0][1])
    identifier = _children(recipient[1][1])
    blob = identifier[0][1]
    if identifier[0][0] != 4 or not blob.startswith(bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")):
        raise ValueError("Recipient lacks a classic DPAPI blob")
    key_algorithm = _children(recipient[2][1])[0]
    if key_algorithm not in [(6, bytes.fromhex("6086480165030401") + bytes([oid])) for oid in (5, 25, 45)]:
        raise ValueError("Unsupported CMS key wrap algorithm")
    encrypted = _children(envelope[2][1])
    algorithm = _children(encrypted[1][1])
    if algorithm[0] not in [(6, bytes.fromhex("6086480165030401") + bytes([oid])) for oid in (6, 26, 46)]:
        raise ValueError("Unsupported clipboard content encryption algorithm")
    params = _children(algorithm[1][1])
    nonce = params[0][1]
    if params[0][0] != 4 or len(nonce) != 12:
        raise ValueError("Unsupported GCM nonce")
    if len(params) < 2 or int.from_bytes(params[1][1], "big") != 16:
        raise ValueError("Unsupported GCM authentication tag length")
    ciphertext = encrypted[2][1] if len(encrypted) > 2 and encrypted[2][0] == 0x80 else data[end:]
    if len(ciphertext) < 16:
        raise ValueError("Missing encrypted clipboard content")
    return blob, recipient[3][1], nonce, ciphertext


def decrypt_cms(data: bytes, master_key: bytes) -> bytes:
    protected, wrapped, nonce, ciphertext = parse_clipboard_cms(data)
    blob = Blob(protected)
    if not blob.decrypt(master_key):
        raise ValueError("DPAPI blob HMAC verification failed")
    kek = blob.clear_text
    content_key = aes_key_unwrap(kek, wrapped)
    return AESGCM(content_key).decrypt(nonce, ciphertext, None)


def _load_masterkey(user, guid, nt_hash: str | None, candidates: list[str]) -> bytes | None:
    sid = user.user.sid
    protect = user.home_path.joinpath("AppData/Roaming/Microsoft/Protect")
    path = protect.joinpath(sid).joinpath(str(guid))
    with path.open("rb") as fh:
        key = MasterKeyFile(fh)
    if nt_hash and key.decrypt_with_hash(sid, bytes.fromhex(nt_hash)):
        return key.key
    for password in candidates:
        nt = MD4.new(password.encode("utf-16-le")).digest()
        if key.decrypt_with_password(sid, password) or key.decrypt_with_hash(sid, nt):
            return key.key
    history = protect.joinpath("CREDHIST")
    if history.exists():
        for password in candidates:
            with history.open("rb") as fh:
                records = CredHistFile(fh)
            records.decrypt(hashlib.sha1(password.encode("utf-16-le")).digest())
            for entry in records.entries:
                if entry.decrypted:
                    for digest in (entry.sha1, entry.nt):
                        if digest and key.decrypt_with_hash(sid, digest):
                            return key.key
    return None


def recover_clipboard(target, candidates: list[str], *, user_candidates=None, restrict_to_candidates=False) -> list[dict]:
    try:
        nt_hashes = {str(record.username).casefold(): str(record.nt) for record in target.sam()}
    except Exception:
        nt_hashes = {}
    records = []
    text_name = base64.b64encode(b"Text").decode("ascii")
    for user in target.user_details.all_with_home():
        home = user.home_path
        username = str(user.user.name)
        if restrict_to_candidates and username.casefold() not in (user_candidates or {}):
            continue
        clipboard = home.joinpath("AppData/Local/Microsoft/Windows/Clipboard")
        if not clipboard.exists():
            continue
        for parent_name in ("Pinned", "HistoryData"):
            parent = clipboard.joinpath(parent_name)
            if not parent.exists():
                continue
            for item in parent.rglob(text_name):
                if item.is_dir():
                    continue
                record = {"user": username, "source": str(item), "status": "unverified"}
                try:
                    collection_metadata = item.parent.parent.joinpath("metadata.json")
                    if collection_metadata.exists():
                        with collection_metadata.open("rb") as metadata_file:
                            raw_metadata = metadata_file.read(65536)
                        encoding = "utf-16" if raw_metadata.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
                        meta = json.loads(raw_metadata.decode(encoding))
                        timestamp = (meta.get("items", {}).get(item.parent.name, {}) or {}).get("timestamp")
                        if timestamp:
                            record["timestamp"] = timestamp
                except (OSError, ValueError, UnicodeError):
                    pass
                try:
                    with item.open("rb") as fh:
                        data = fh.read()
                    blob_data, _, _, _ = parse_clipboard_cms(data)
                    blob = Blob(blob_data)
                    record["masterkey_guid"] = str(blob.guid)
                    scoped = (user_candidates or {}).get(username.casefold(), candidates)
                    key = _load_masterkey(user, blob.guid, nt_hashes.get(username.casefold()), scoped)
                    if key is None:
                        record["reason"] = "No verified current or historical DPAPI master key"
                    else:
                        plaintext = decrypt_cms(data, key)
                        record["text"] = plaintext.decode("utf-16-le").strip("\ufeff\x00")
                        record["status"] = "verified"
                except Exception as error:
                    record["reason"] = f"{type(error).__name__}: {error}"
                records.append(record)
    return records


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--img", required=True)
    ap.add_argument("--password-candidates", type=Path, help="User-account passwords derived from evidence, one candidate per line")
    ap.add_argument("--out", type=Path, required=True, help="Write verified text and source provenance to sandbox JSON")
    args = ap.parse_args()
    # Upstream CREDHIST diagnostics can include password-derived hashes.
    logging.getLogger("dissect.target.plugins.os.windows.credential.credhist").setLevel(logging.ERROR)
    candidates = args.password_candidates.read_text(encoding="utf-8-sig").splitlines() if args.password_candidates else []
    records = recover_clipboard(Target.open(args.img), candidates)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[CLIPBOARD] {sum(item['status'] == 'verified' for item in records)}/{len(records)} verified -> {args.out}")


if __name__ == "__main__":
    main()
