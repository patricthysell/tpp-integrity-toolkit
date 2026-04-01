# edsign – Signing Tool for Ed25519 (RFC 8032)

## Summary

`edsign` is a command-line tool for **signing** and **verifying** files with **Ed25519** according to **RFC 8032**.
All signatures use SHA-512 prehashing of file contents before signing.

## Goals

- Robust, standards-compliant signing/verification.
- **Interoperability**: standard PEM key formats (PKCS#8 private, SPKI public).
- Simple CLI with clear error messages.
- No self-implemented cryptographic primitives.
- Base64-encoded signatures for easy transport.

## Non-Goals

- No GUI.
- No network transport.
- No directory scanning or batch operations (single file per command invocation).

## Definitions

- **Ed25519**: EdDSA over Curve25519 with SHA-512 prehashing of file contents.
- **PKCS#8 PEM**: Standard format for private key storage (`.pem` files).
- **SPKI PEM**: Standard format for public key storage (`.pub.pem` files).
- **Signature**: Base64-encoded 64-byte Ed25519 signature.

## Requirements (Functional)

1. **Key Generation**
   - Generate Ed25519 keypair (32-byte private key and 32-byte public key).
   - Save private key as PKCS#8 PEM file (`*.pem`).
   - Save public key as SPKI PEM file (`*.pub.pem`).

2. **Signing**
   - Read file contents, compute SHA-512 digest.
   - Sign the digest with Ed25519 private key.
   - Write Base64-encoded 64-byte signature to `.sig` file.

3. **Verification**
   - Read file contents, compute SHA-512 digest.
   - Decode Base64 signature from `.sig` file.
   - Verify signature against digest using Ed25519 public key.
   - Return exit code 0 on success (prints "OK"), non-zero on failure.

4. **CLI**

   **Generate keypair:**

   ```bash
   edsign gen-key --output <path>
   edsign gen-key -o <path>
   ```

   Creates `<path>.pem` (PKCS#8 private key) and `<path>.pub.pem` (SPKI public key).

   **Sign a file:**

   ```bash
   edsign sign --private-key <key.pem> --input <file> [--output <file.sig>]
   edsign sign -k <key.pem> -i <file> [-o <file.sig>]
   edsign sign --alg ed25519 --private-key <key.pem> --input <file>
   ```

   If `--output` is omitted, signature is written to `<file>.sig`.
   `--alg` defaults to `ed25519` (currently the only supported algorithm).

   **Verify a signature:**

   ```bash
   edsign verify --input <file> --signature <file.sig> --public-key <key.pub.pem>
   edsign verify -i <file> -s <file.sig> -k <key.pub.pem>
   edsign verify --alg ed25519 --input <file> --signature <file.sig> --public-key <key.pub.pem>
   ```

   `--alg` defaults to `ed25519`.

## Requirements (Non-Functional)

- **Security**: only well-reputed libraries (`ed25519-dalek`, `sha2`), no custom cryptographic algorithms.
- **Memory**: Files are read in chunks during SHA-512 computation (streaming).
- **Portability**: Linux/Windows/macOS.
- **Observability**: clear error messages; informative diagnostics.

## Compatibility

- Follow **RFC 8032** Ed25519 specification.
- Use standard PEM formats (PKCS#8 and SPKI) for interoperability with other tools.
- Base64 signature encoding for text-safe transport.

## Error Handling

- Errors in file I/O, Base64 decoding, PEM parsing, invalid algorithm, incorrect signature length → meaningful error message + non-zero exit code.
- No sensitive data (private keys, digests) in error messages.

## Future Extensions

- Ed25519ph implementation for explicit prehashing control.
- Encrypted private key storage (age or PEM encryption).
- Key derivation functions (KDF) for passphrase-protected keys.
