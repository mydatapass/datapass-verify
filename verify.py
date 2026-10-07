#!/usr/bin/env python3
"""
Standalone offline verifier for MyDataPass.

Two independent checks, both fully offline (no MyDataPass servers):

  1) Package integrity / decryption (AES-256-GCM, PBKDF2-HMAC-SHA256 310k):
         python verify.py package.json [--out exported-data.bin]

  2) Execution-certificate signature (Ed25519) against the PINNED public key.
     This proves the certificate was issued by MyDataPass and was not altered.
         python verify.py --cert execution-certificate.html

Install deps:  pip install cryptography
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidTag, InvalidSignature
except ImportError:
    sys.exit("Missing dependency. Install with: pip install cryptography")

PBKDF2_ITERATIONS = 310_000
REQUIRED_FIELDS = ("ciphertext_b64", "iv_b64", "salt_b64", "hash_sha256")

# kid -> pinned public-key file (next to this script). On key rotation, add the new
# kid + its archived public key here; old certificates keep verifying with their kid.
HERE = os.path.dirname(os.path.abspath(__file__))
PINNED_KEYS = {
    "mdp-ed25519-2026": "cert-public-key.pem",
}


# ── Package integrity ────────────────────────────────────────────────────────
def derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt,
        iterations=PBKDF2_ITERATIONS, dklen=32,
    )


def verify_package(path: str, out: str | None) -> int:
    with open(path, "r", encoding="utf-8") as f:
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
    if out:
        with open(out, "wb") as f:
            f.write(plaintext)
        print(f"Plaintext written to {out}")
    return 0


# ── Certificate signature (Ed25519) ──────────────────────────────────────────
def canonicalize(value) -> str:
    """Byte-for-byte match of the issuer's canonical JSON (sorted keys, compact)."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    keys = sorted(value.keys())
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonicalize(value[k]) for k in keys) + "}"


def load_signed(path: str) -> dict:
    """Accepts the certificate .html (embedded manifest) or a raw signed-JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    m = re.search(r'id="dp-manifest"[^>]*>(.*?)</script>', raw, re.S)
    blob = m.group(1) if m else raw
    blob = blob.replace("\\u003c", "<")  # undo the HTML-safe escaping
    return json.loads(blob)


def verify_certificate(path: str) -> int:
    signed = load_signed(path)
    manifest = signed.get("manifest")
    signature_b64 = signed.get("signature")
    if manifest is None:
        sys.exit("FAIL: no manifest found in the file.")
    if not signature_b64:
        sys.exit("FAIL: certificate is UNSIGNED (a draft / not sealed). Nothing to verify.")

    kid = manifest.get("kid")
    keyfile = PINNED_KEYS.get(kid)
    if not keyfile:
        sys.exit(f"FAIL: unknown key id '{kid}'. This verifier pins: {', '.join(PINNED_KEYS) or '(none)'}.")
    with open(os.path.join(HERE, keyfile), "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    if not isinstance(pub, Ed25519PublicKey):
        sys.exit("FAIL: pinned key is not an Ed25519 public key.")

    # IMPORTANT: verify against the PINNED key, never the publicKey embedded in the document.
    message = canonicalize(manifest).encode("utf-8")
    try:
        pub.verify(base64.b64decode(signature_b64), message)
    except InvalidSignature:
        sys.exit("FAIL: signature does NOT match — forged or tampered certificate.")

    embedded = (signed.get("publicKey") or "").strip()
    with open(os.path.join(HERE, keyfile), "r", encoding="utf-8") as f:
        pinned_pem = f.read().strip()
    note = "" if embedded == pinned_pem else "  (note: embedded publicKey differs from pinned — ignored, as it must be)"

    print(f"OK: certificate signature valid (kid={kid}, key={keyfile}).{note}")
    print(f"    token:        {manifest.get('token')}")
    print(f"    packageHash:  {manifest.get('packageHash')}")
    print(f"    vendor:       {(manifest.get('vendor') or {}).get('company')}")
    print(f"    recipient:    {(manifest.get('recipient') or {}).get('name')}")
    print(f"    sealedAtUtc:  {manifest.get('sealedAtUtc')}")
    print("    Tip: also recompute the ZIP's package hash and compare with packageHash above.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a MyDataPass package or execution certificate offline.")
    parser.add_argument("package", nargs="?", help="Path to the package JSON file (integrity check)")
    parser.add_argument("--cert", help="Path to the execution certificate (.html) — verifies the Ed25519 signature")
    parser.add_argument("--out", help="Write decrypted plaintext to this file (package mode)")
    args = parser.parse_args()

    if args.cert:
        return verify_certificate(args.cert)
    if args.package:
        return verify_package(args.package, args.out)
    parser.error("provide a package JSON, or --cert <certificate.html>")


if __name__ == "__main__":
    sys.exit(main())
