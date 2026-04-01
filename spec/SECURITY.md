# Security & Threat Model

## Principles

- **Standards Compliance**: RFC 8032 Ed25519 via `ed25519-dalek`, SHA-512 via `sha2`.
- **No Custom Cryptographic Primitives**: Uses only well-vetted, battle-tested libraries.
- **PEM Formatting**: Standard PKCS#8 (private) and SPKI (public) key formats.
- **Deterministic Signatures**: Ed25519 provides deterministic nonces (handled by library).
- **Prehashing**: All signatures use SHA-512 digest before signing.

## Threat Model

### Forged Signatures

- **Mitigation**: Ed25519 signatures are unforgeable under the discrete log assumption.
- Verification checks signature length (64 bytes) and uses strict verification mode.
- Public key is validated during SPKI PEM parsing and Ed25519 key construction.

### Manipulated Files

- **Detection**: SHA-512 digest is included in the signature context; any file modification invalidates the signature.
- **Mitigation**: Signature verification recomputes SHA-512 and checks signature bytes match.

### Manipulated Keys

- **Private keys (PKCS#8 PEM)**: Parsed by standard library; invalid PEM/DER is rejected with clear error.
- **Public keys (SPKI PEM)**: Parsed and validated; must be valid Ed25519 key in SPKI format.
- **Base64 signatures**: Decoded with validation; invalid Base64 or wrong length rejected.

### Information Leakage

- Private keys are never printed to stdout/stderr.
- Error messages are informative but don't leak key material.
- Working buffers are not zeroed in current implementation (future enhancement).

### Denial of Service

- File reading happens in a streaming fashion during SHA-512 computation (64 KiB buffers).
- No arbitrary allocations based on file size or signature content.

## Dependency Risk

- **Pinned versions**: Specify exact or narrow version ranges for `ed25519-dalek`, `sha2`, `serde_json`, `base64`.
- **Security audit**: Run `cargo audit` in CI to detect known vulnerabilities.
- **Maintenance**: Use stable Rust (not nightly) to ensure compatibility and security patches.

## Key Management

- **Private keys**: Stored as PKCS#8 PEM files. Protect with OS file permissions (chmod 600 on Unix).
- **Public keys**: Distributed as SPKI PEM files (can be world-readable).
- **Future enhancements**: Encrypted private key storage using age or PEM encryption standards.

## Code Policy

- **No unsafe code**: All memory safety guaranteed by Rust type system.
- **Panic-free**: Errors use `Result<T>` and anyhow for graceful error handling.
- **Strict validation**: All external inputs (files, paths, key formats) validated before use.
