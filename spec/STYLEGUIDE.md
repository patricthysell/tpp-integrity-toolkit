# Code Style & Guidelines

## General

- **Rust 2021**, run `cargo fmt` and `cargo clippy -- -D warnings`.
- Naming: `snake_case` (functions/variables), `UpperCamelCase` (types/enums).
- Clear error messages using `anyhow::Result` and `anyhow::Context`.

## Error Handling

- Use `Result<T, anyhow::Error>` with `anyhow::Context` for wrapping.
- **No `unwrap()`/`expect()`** in production code (allowed in tests).
- Main CLI function returns non-zero exit code on error.

## Logging & UX

- Informational status messages to **stderr** (via `eprintln!`), success/result messages to **stdout** (via `println!`).
- Brief but precise help text and descriptions in clap command/argument definitions.
- Exit code 0 on success, non-zero on failure.

## Performance & Memory

- **Signing**: Loads entire file into memory, computes SHA-512, and signs the digest.
- **Verification**: Streams file in 64 KiB chunks to compute SHA-512 digest before verifying signature.
- Future: Consider ed25519ph implementation for large file support without loading entire file.

## Secure Code

- **No custom cryptography**. Use only `ed25519-dalek` (key generation, signing, verification) and `sha2` (hashing).
- **No secrets in logs or output**. Private keys are never printed to stdout/stderr.
- **Strict input validation**: PEM parsing, Base64 decoding, signature length checks, algorithm validation.
- Handle all errors gracefully; provide informative error messages without leaking sensitive information.

## Testability

- **Separation of concerns**: Cryptographic logic in `crypto` module (`keys.rs`, `sign.rs`), CLI as thin wrapper in `main.rs`.
- Expose public functions from `lib.rs` for unit testing and integration testing.
- Unit tests in `tests/` directory; test data in `tests/payload/` if needed.
- Run tests with `cargo test` and verify no warnings.
