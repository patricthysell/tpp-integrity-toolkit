# Test Plan

## Goal

Validate correctness, compatibility, and robustness for `ed25519` signature generation and verification with PEM key formats and Base64-encoded signatures.

## Test Organization

### Unit Tests (`tests/keys.rs`)

- **Key Generation**:
  - Generate Ed25519 keypair with `generate_keypair()`
  - Verify `.pem` (PKCS#8 private key) and `.pub.pem` (SPKI public key) files are created
  - Verify PEM files start with correct headers: `-----BEGIN PRIVATE KEY-----` and `-----BEGIN PUBLIC KEY-----`
  - Verify key lengths: 32 bytes for both private and public keys
  - Round-trip verification: derive public key from private key and compare

### Unit Tests (`tests/sign.rs`)

- **Signing & Verification**:
  - Test with empty algorithm string `""` (defaults to ed25519)
  - Test with explicit algorithm `"ed25519"`
  - Sign file and verify signature with generated keys
  - Verify that invalid algorithm `"ed25519ph"` returns error (not yet implemented)

### CLI Integration Tests (`tests/cli.rs`)

- **gen-key command**:
  - Long flag: `--output <path>` creates `.pem` and `.pub.pem` files
  - Short flag: `-o <path>` creates `.pem` and `.pub.pem` files

- **sign command**:
  - Long flags: `--private-key <key.pem> --input <file> --output <file.sig>`
  - Short flags: `-k <key.pem> -i <file> -o <file.sig>`
  - Verify signature file is created at specified location

- **verify command**:
  - Long flags: `--input <file> --signature <file.sig> --public-key <key.pub.pem>`
  - Short flags: `-i <file> -s <file.sig> -k <key.pub.pem>`
  - Verify command succeeds (exit code 0, prints "OK") on valid signature
  - Verify command fails (exit code != 0) on invalid signature

### Test Data

- Reference file: `./tests/payload/node_payload.bin` used for signing/verification tests

## Acceptance Criteria

- All unit tests pass: key generation produces valid PEM files with correct format and lengths
- All CLI tests pass: both long and short flags work correctly for all commands
- Sign/verify round-trip works: files signed with generated keys verify successfully
- Algorithm validation: invalid algorithms are rejected with clear error messages
- PEM parsing: invalid or corrupted PEM files produce helpful error messages
- Base64 handling: invalid Base64 signatures are detected and reported

## Future Tests

- Ed25519ph implementation tests (when implemented)
- Large file support tests (when ed25519ph is available)
- Negative tests for corrupted files, incorrect signatures, wrong public keys
- RFC 8032 official test vectors validation

## Execution

- Run unit tests: `cargo test --lib`
- Run integration tests: `cargo test --test '*'`
- Run all tests: `cargo test`
- Ensure no warnings: `cargo test -- --nocapture` to see output
