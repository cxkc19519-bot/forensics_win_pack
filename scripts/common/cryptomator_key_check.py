#!/usr/bin/env python3
"""Read-only verification of evidence-derived candidates against wrapped vault keys."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap


def verify_password(masterkey: dict, password: str) -> bool:
    cost = int(masterkey["scryptCostParam"])
    block_size = int(masterkey["scryptBlockSize"])
    if cost < 2 or cost & (cost - 1) or block_size <= 0 or 128 * cost * block_size > 256 * 1024 * 1024:
        raise ValueError("Unsupported scrypt parameters within the memory limit")
    key = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(masterkey["scryptSalt"]),
                         n=cost, r=block_size, p=1, dklen=32, maxmem=256 * 1024 * 1024)
    try:
        primary = aes_key_unwrap(key, base64.b64decode(masterkey["primaryMasterKey"]))
        hmac_key = aes_key_unwrap(key, base64.b64decode(masterkey["hmacMasterKey"]))
    except InvalidUnwrap:
        return False
    return len(primary) == len(hmac_key) == 32


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--masterkey", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, required=True, help="UTF-8 file with one evidence-derived candidate per line")
    args = parser.parse_args()
    masterkey = json.loads(args.masterkey.read_text(encoding="utf-8-sig"))
    for i, line in enumerate(args.candidates.read_text(encoding="utf-8-sig").splitlines(), 1):
        if line:
            print(f"candidate line {i}: {'verified' if verify_password(masterkey, line) else 'not verified'}")


if __name__ == "__main__":
    main()
