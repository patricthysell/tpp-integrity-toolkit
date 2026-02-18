# Architecture

## Module Overview

```bash
src/
  lib.rs             # Library exports (crypto module)
  main.rs            # CLI entry point, command handling
  crypto/
    mod.rs           # Public API exports
    keys.rs          # Ed25519 keypair generation in PEM format
    sign.rs          # Signing and verification with SHA-512 prehashing
```

## Data Flows

### Signing (Ed25519)

1. Read entire file into memory
2. Compute SHA-512 digest of file contents
3. Sign the digest using Ed25519 private key (PKCS#8 PEM)
4. Encode signature (64 bytes) as Base64
5. Write Base64-encoded signature to `.sig` file

```text
file → read_all() → SHA-512(data) → sign(digest) → Base64 → .sig file
```

### Verification (Ed25519)

1. Read file in 64 KiB chunks, stream to SHA-512 hasher
2. Compute SHA-512 digest of entire file
3. Read and Base64-decode signature from `.sig` file
4. Parse public key from SPKI PEM format
5. Verify signature against digest using Ed25519 public key

```text
file → stream(64 KiB) → SHA-512(data) → Base64_decode(signature) → verify(digest, sig, pubkey)
```

## Key Formats

- **Private Key (`.pem`)**: PKCS#8 PEM format, encrypted with OsRng
- **Public Key (`.pub.pem`)**: SPKI PEM format, derived from private key
- **Signature (`.sig`)**: Base64-encoded 64-byte Ed25519 signature

## Algorithm Support

- **Ed25519**: Fully implemented (sign/verify with SHA-512 prehashing)
- **Ed25519ph**: Placeholder only, returns "not yet implemented" error

Algorithm selection via string parameter:

- `""` or `"ed25519"` → use ed25519
- `"ed25519ph"` → error (not implemented)
- other values → error (unknown algorithm)

## API Contracts

- `generate_keypair(output: &Path)` → `Result<()>` - creates `.pem` and `.pub.pem` files
- `sign_file(alg: &str, private_key: &Path, input: &Path, sig: &Path)` → `Result<()>` - signs file, writes `.sig`
- `verify_file(alg: &str, input: &Path, signature: &Path, public_key: &Path)` → `Result<()>` - verifies, returns error on mismatch
- All functions return `anyhow::Result` with context via `anyhow::Context`

## Dependencies

Core cryptography:

- `ed25519-dalek` (2.1) - Ed25519 signing and verification with PKCS#8/SPKI support
- `sha2` (0.10) - SHA-512 hashing
- `rand` (0.8) - Cryptographic RNG for keypair generation

Parsing and formatting:

- `pem` (3) - PEM file parsing and encoding
- `pkcs8` (0.10) - PKCS#8 key parsing
- `base64` (0.22) - Signature encoding/decoding

CLI and errors:

- `clap` (4.4) - Command-line argument parsing with derive macros
- `anyhow` (1.0) - Error handling with context

## Execution Model

- Single-threaded CLI application
- File I/O: buffered reading in 64 KiB chunks for verification
- Memory: Signing loads entire file; verification streams to minimize memory usage
- No global state, no `unsafe` code, no mutexes required
- Non-blocking (no async/await)
