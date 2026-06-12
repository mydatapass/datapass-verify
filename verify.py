#!/usr/bin/env python3
"""
Standalone verifier for DataPass export packages.

Decrypts a package (AES-256-GCM, PBKDF2-HMAC-SHA256 310k iterations) and
verifies the plaintext SHA-256 digest — entirely offline, no DataPass
servers involved.

Usage:
    pip install cryptography
    python verify.py package.json [--out exported-data.bin]
"""
import argparse
import base64
import getpass
import hashlib
import json
import sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    sys.exit("Missing dependency. Install with: pip install cryptography")

PBKDF2_ITERATIONS = 310_000
REQUIRED_FIELDS = ("ciphertext_b64", "iv_b64", "salt_b64", "hash_sha256")


def derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt,
        iterations=PBKDF2_ITERATIONS, dklen=32,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a DataPass export package offline.")
    parser.add_argument("package", help="Path to the package JSON file")
    parser.add_argument("--out", help="Write decrypted plaintext to this file")
    args = parser.parse_args()

    with open(args.package, "r", encoding="utf-8") as f:
        pkg = json.load(f)

    missing = [k for k in REQUIRED_FIELDS if k not in pkg]
    if missing:
        sys.exit(f"FAIL: package is missing fields: {', '.join(missing)}")

    passphrase = getpass.getpass("Passphrase: ")
    salt = base64.b64decode(pkg["salt_b64"])
    iv = base64.b64decode(pkg["iv_b64"])
    ciphertext = base64.b64decode(pkg["ciphertext_b64"])

    key = derive_key(passphrase, salt)
    try:
        plaintext = AESGCM(key).decrypt(iv, ciphertext, None)
    except InvalidTag:
        sys.exit("FAIL: decryption failed — wrong passphrase or tampered ciphertext (GCM tag mismatch).")

    digest = hashlib.sha256(plaintext).hexdigest()
    if digest != pkg["hash_sha256"]:
        sys.exit(f"FAIL: integrity mismatch.\n  expected {pkg['hash_sha256']}\n  got      {digest}")

    print(f"OK: package authentic and intact ({len(plaintext):,} bytes, sha256={digest})")
    if args.out:
        with open(args.out, "wb") as f:
            f.write(plaintext)
        print(f"Plaintext written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
