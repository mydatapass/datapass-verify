# MyDataPass Export Package Format (v1)

A MyDataPass export package is a UTF-8 JSON document with exactly these fields:

```json
{
  "ciphertext_b64": "<Base64-encoded AES-256-GCM ciphertext (includes the 16-byte GCM tag)>",
  "iv_b64": "<Base64-encoded 12-byte random nonce>",
  "salt_b64": "<Base64-encoded 16-byte random KDF salt>",
  "hash_sha256": "<lowercase hex SHA-256 digest of the original plaintext>"
}
```

## Encryption pipeline

1. A fresh 16-byte salt and 12-byte nonce are generated per package (CSPRNG).
2. The 32-byte AES key is derived from the recipient passphrase:
   `key = PBKDF2-HMAC-SHA256(passphrase, salt, iterations=310000, dklen=32)`
3. The plaintext is encrypted with AES-256-GCM using the nonce, with no additional authenticated data (AAD).
4. The SHA-256 digest of the plaintext is recorded in `hash_sha256` before encryption.

## Decryption / verification

1. Decode `salt_b64`, `iv_b64`, `ciphertext_b64` from Base64.
2. Derive the key with the same PBKDF2 parameters.
3. Decrypt with AES-256-GCM. A GCM tag failure means a wrong passphrase **or** tampered ciphertext — reject the package.
4. Compute SHA-256 of the recovered plaintext and compare with `hash_sha256`.

Reference implementations: [`verify.py`](../verify.py) (Python) and [`verify.html`](../verify.html) (WebCrypto, offline browser).

## Design notes

- **Why PBKDF2 and not Argon2?** PBKDF2-SHA256 is the strongest KDF natively available in browser WebCrypto, which enables fully offline browser-side verification with zero dependencies. An Argon2 upgrade is planned once WASM-based verification is bundled; the format version will be bumped.
- **Why no AAD?** The package carries no associated metadata that requires binding to the ciphertext; integrity of the content itself is covered by the GCM tag and the plaintext digest.
- Passphrase strength matters: the format's security against brute force depends on the delivered passphrase, which MyDataPass generates with high entropy and transmits out-of-band from the package.
