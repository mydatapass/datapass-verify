# MyDataPass Security Model

This document describes how MyDataPass handles data during a customer offboarding export. It is written for CTOs and security teams evaluating the service.

## Principles

1. **Zero plaintext retention.** Exported content is encrypted in memory and delivered as ciphertext only. MyDataPass never writes exported content to disk in plaintext.
2. **We cannot read your data after delivery.** The decryption passphrase is generated for the recipient and is never stored by MyDataPass. There is no recovery mechanism — by design.
3. **Trust through verifiability.** The package format and verification tooling in this repository let any recipient independently confirm integrity and authenticity, offline, without MyDataPass involvement.

## Cryptography

| Aspect | Choice |
|---|---|
| Content encryption | AES-256-GCM (authenticated encryption) |
| Key derivation | PBKDF2-HMAC-SHA256, 310,000 iterations, 32-byte key |
| Salt / nonce | 16-byte random salt, 12-byte random nonce, per package |
| Integrity | GCM authentication tag + SHA-256 digest of the plaintext |

All primitives are industry-standard and available in every major platform (OpenSSL, WebCrypto, .NET, JVM), so packages remain recoverable independently of MyDataPass.

## What we retain

Only operational metadata, for audit purposes: export job IDs, timestamps, item counts, delivery status, and SHA-256 digests. See [audit log format](docs/audit-log-format.md).

## API credentials

Client API credentials are scoped to the export job, used only for its duration, and revocable by the client at any time.

## Certifications — honest status

MyDataPass does not currently hold ISO 27001 or SOC 2 certification. We compensate with radical transparency: this public format specification, offline verification tooling, a signed GDPR Art. 28 Data Processing Agreement before any export involving real personal data, and direct access to our technical lead during evaluation.

## Responsible disclosure

If you find a security issue in the format or the verifiers, email **silvia@mydatapass.pro** with subject `SECURITY`. We commit to acknowledging reports within 72 hours.
