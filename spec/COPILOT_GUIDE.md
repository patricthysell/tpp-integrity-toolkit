# Copilot Guide – Spec-Driven Prompting

## Purpose

Maximize quality of code generated/modified by Copilot through **spec-driven prompting**.

## Project Overview

**edsign** is an Ed25519 file signing tool with:

- PEM key formats (PKCS#8 private, SPKI public)
- SHA-512 prehashing before signing
- Base64-encoded signatures
- Three commands: `gen-key`, `sign`, `verify`
- Streaming verification (64 KiB buffers)

## Context Setup

- Keep **SPEC.md**, **ARCH.md**, **STYLEGUIDE.md**, **TESTPLAN.md**, **SECURITY.md** in the repository
- In Copilot Chat: reference with **@workspace** and point to specific sections
- For code modifications: paste relevant sections from `src/` files

## Prompt Patterns (Examples)

### Initialize Project Structure

> @workspace Read SPEC.md §Requirements and ARCH.md §Module Overview. Create Rust 2021 project `edsign` with:
>
> - `src/lib.rs` exporting `crypto` module
> - `src/main.rs` with clap CLI (commands: `gen-key`, `sign`, `verify`)
> - `src/crypto/keys.rs` with `generate_keypair(output: &Path)` function
> - `src/crypto/sign.rs` with `sign_file()` and `verify_file()` functions
> - `Cargo.toml` with dependencies: `ed25519-dalek`, `sha2`, `clap`, `anyhow`, `base64`, `rand`, `pem`, `pkcs8`

### Implement Key Generation

> Implement `generate_keypair()` in `src/crypto/keys.rs` per ARCH.md §Key Formats:
>
> - Generate Ed25519 keypair using `ed25519_dalek::SigningKey::generate(OsRng)`
> - Encode private key as PKCS#8 PEM → write to `output.pem`
> - Encode public key as SPKI PEM → write to `output.pub.pem`
> - Return `Result<()>` with anyhow error context

### Implement Signing

> Implement `sign_file()` and `sign_ed25519()` in `src/crypto/sign.rs` per ARCH.md §Signing:
>
> - Load PKCS#8 PEM private key from file
> - Read entire input file into memory
> - Compute SHA-512 digest of file contents
> - Sign digest using `SigningKey::sign()`
> - Encode 64-byte signature as Base64
> - Write Base64 signature to `.sig` file
> - Use `anyhow::Context` for error wrapping

### Implement Verification

> Implement `verify_file()` and `verify_ed25519()` in `src/crypto/sign.rs` per ARCH.md §Verification:
>
> - Open input file, stream in 64 KiB chunks (BufReader with buffer)
> - Compute SHA-512 digest via streaming
> - Read and decode Base64 signature from `.sig` file
> - Parse SPKI PEM public key file
> - Verify signature bytes against digest
> - Use `verify_strict()` for constant-time comparison
> - Return error on mismatch

### Write Tests

> Write tests in `tests/keys.rs` and `tests/sign.rs` per TESTPLAN.md §Unit Tests:
>
> - Generate keypair: verify `.pem` and `.pub.pem` exist with correct headers
> - Sign/verify round-trip: generate keys, sign file, verify with public key
> - Algorithm validation: test `""` and `"ed25519"` default to ed25519
> - Use `tempfile` crate for temporary test files
> - Use reference file `./tests/payload/node_payload.bin` for signing tests

### CLI Integration Tests

> Write CLI tests in `tests/cli.rs` per TESTPLAN.md §CLI Integration Tests:
>
> - Test `gen-key` with both `--output` (long) and `-o` (short) flags
> - Test `sign` with `--private-key/-k`, `--input/-i`, `--output/-o` flags
> - Test `verify` with `--input/-i`, `--signature/-s`, `--public-key/-k` flags
> - Use `Command::new("cargo").args(["run", "--", ...])` to invoke binary
> - Assert exit status and file existence

### Security Review

> @workspace Review code against SECURITY.md §Threat Model and §Code Policy:
>
> - No custom cryptography (use only `ed25519-dalek`, `sha2`)
> - No panics (use `Result<>` everywhere)
> - No `unwrap()` or `expect()` in production code
> - No private keys in logs or error messages
> - Validate PEM format, Base64, signature length
> - Check for `unsafe` blocks (should be none)

### Performance Verification

> Ensure verification streams efficiently per ARCH.md §Data Flows:
>
> - BufReader with 64 KiB buffer in `verify_ed25519()`
> - Hasher fed incrementally from buffer
> - No entire file loaded into memory during verification
> - Document peak RAM usage (should be constant regardless of file size)

## Working with Copilot Edits

1. **File-specific edits**: "In `src/crypto/sign.rs`, update `verify_ed25519()` to add context to the `verify_strict()` error: `.context("signature verification failed")`"

2. **New function**: "Add `sign_file_sha512()` helper in `src/crypto/sign.rs` that takes file path and PEM private key string, returns `Signature`"

3. **Test additions**: "Add test `test_cli_verify_short_flags_should_pass()` in `tests/cli.rs` using `-i`, `-s`, `-k` flags (short forms)"

## Anti-Patterns

- **Too broad**: "fix the code" → be specific: "Add `.context()` error wrapping to all file I/O operations"
- **Missing context**: Don't assume API → paste exact function signature you want modified
- **Unclear references**: Don't say "make it secure" → reference SECURITY.md §Secure Code section
- **Incomplete requirements**: Don't say "implement sign" → specify algorithm (ed25519), formats (PEM + Base64), error handling (Result<>)

## Key Reference Points

- **SPEC.md**: CLI arguments, algorithm support, signature format
- **ARCH.md**: Module structure, data flows, buffer sizes, PEM/Base64 formats
- **STYLEGUIDE.md**: Rust 2021, snake_case/UpperCamelCase, no unsafe, error handling
- **TESTPLAN.md**: Test organization, CLI flag combinations, round-trip validation
- **SECURITY.md**: Input validation, no custom crypto, threat model mitigation
