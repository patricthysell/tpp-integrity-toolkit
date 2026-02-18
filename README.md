# tpp-integrity-toolkit

Practical tools for digital integrity and authenticity

This toolkit provides command-line interface for signing and verifying files using detached Ed25519 signatures over SHA-512 digests.
It allows secure integrity checks and authenticity validation of files exchanged between the B&R Automation Runtime system and edge/cloud environments.

The Automation Studio library `TppSign` implements monocypher-4.0.2 from [monocypher.org](https://monocypher.org) to provide Ed25519 signing, key generation and verification capabilities on B&R controllers.

[Monocypher 4.0.2 source:](https://github.com/LoupVaillant/Monocypher/releases/tag/4.0.2)

## Disclaimer

This software is released as open source by **company name**. It is provided
for general use and does not constitute an official product, commitment, or
supported offering of **company name**. All use is at your own risk, and no
warranty or support obligations of  **company name** apply.

[View the License](LICENSE.md)

## Features

- **Ed25519 Signing**: Sign files using Ed25519 with SHA-512 prehashing
- **RFC 8032 Compliant**: Follows RFC 8032 standards
- **PEM Key Format**: Uses standard PKCS#8 (private) and SPKI (public) PEM formats
- **Base64 Signatures**: Signatures stored as Base64-encoded data
- **Portable**: Runs on Linux and Windows
- **Clear Error Messages**: Helpful diagnostics for troubleshooting

## Installation

### Prerequisites

- Rust 2021 edition
- Cargo package manager

[How to install Rust and Cargo](https://rust-lang.org/tools/install/)

### Build from Source

A build script is prepared that runs all foematting, linting, building and testing.
Binaries both for Linux and Windows are built.
WSL (Windows Subsystem for Linux) is prefered for building.

```bash
cd tpp-integrity-toolkit
wsl
./scripts/build-release.sh
```

The binary will be available at `target/release/edsign` (or `target/release/edsign.exe` on Windows).

### Automation Studio demo flow

The Automation Studio demo runs a full round trip where the server signs a payload, the PLC verifies it, then generates its own key pair and signs a PLC payload for Server to validate.

1. Run **.\scripts\setup-plc-demo.ps1** script to generate the server key pair and sign `to_plc/node_payload.bin`.These USER files are packaged with the project so they transfer to ARsim alongside the application.
2. Transfer the project to ARsim (e.g., through Automation Studio's Transfer tool). The USER partition created during the build is copied to the simulation controller automatically.
3. In Automation Studio open the watch window for the Demo task and set `DemoState := 1`. The state machine first verifies the node payload, then derives the PLC key pair at `to_plc/plc_private.pem` and `to_server/plc_public.pem`, and finally signs `to_server/plc_payload.bin`. It only advances to the final state when every function block reports `Done = TRUE` and `DemoVerify.Verified = TRUE`.
4. After the sequence reaches state 90 (all blocks idle).
5. Run **verify-plc-demo-files.ps1** to verify the PLC generated artifacts created by the PLC.

If the final verification succeeds, the full edsign ↔ PLC signing loop is validated end to end.

#### Scripts usage

Links to scripts used in demo flow and commands describe on how to use them.

```bash
  .\scripts\setup-plc-demo.ps1
```

[Open setup-plc-demo.ps1](scripts/setup-plc-demo.ps1)

```bash
.\scripts\verify-plc-demo-files.ps1
```

[Ope verify-plc-demo-files.ps1](scripts/verify-plc-demo-files.ps1)

### Generate a Keypair

Generate a new Ed25519 keypair and save it as PEM files:

```bash
edsign gen-key --output ./my-key
```

This creates:

- `my-key.pem` - Secret key in PKCS#8 PEM format
- `my-key.pub.pem` - Public key in SPKI PEM format

### Sign a File

Sign a file with Ed25519 (using SHA-512 prehashing):

```bash
edsign sign --private-key ./my-key.pem --input ./myfile.txt
```

```bash
.\edsign sign --private-key .\my-key.pem --input .\myfile.txt
```

This reads the file content, computes its SHA-512 digest, and creates a signature. Output will be saved to `myfile.txt.sig`.

Specify a custom output location:

```bash
edsign sign --private-key ./my-key.pem --input ./myfile.txt --output ./myfile.sig
```

```bash
.\edsign sign --private-key .\my-key.pem --input .\myfile.txt --output .\myfile.sig
```

### Verify a Signature

Verify that a file matches its signature:

```bash
edsign verify --input ./myfile.txt --signature ./myfile.txt.sig --public-key ./my-key.pub.pem
```

```bash
.\edsign verify --input .\myfile.txt --signature .\myfile.txt.sig --public-key .\my-key.pub.pem
```

If verification succeeds, the tool exits with code `0` and prints `OK`. If verification fails, it exits with a non-zero exit code and prints an error message.

## Examples

### Complete Workflow Linux (Bash)

```bash
# Generate keypair
edsign gen-key --output ./alice-key

# Sign a document
edsign sign --private-key ./alice-key.pem --input ./document.pdf

# Verify the signature
edsign verify --input ./document.pdf --signature ./document.pdf.sig --public-key ./alice-key.pub.pem
# Output: OK
```

### Complete Workflow Windows (Powershell)

```powershell
# Generate keypair
.\edsign gen-key --output .\alice-key

# Sign a document
.\edsign sign --private-key .\alice-key.pem --input .\document.pdf

# Verify the signature
.\edsign verify --input .\document.pdf --signature .\document.pdf.sig --public-key .\alice-key.pub.pem
# Output: OK
```

### Script Integration

Exit codes make it easy to integrate with scripts:

```bash
# Bash example
edsign verify --input file.txt --signature file.txt.sig --public-key key.pub.pem
if [ $? -eq 0 ]; then
 echo "Signature verified successfully"
else
  echo "Signature verification failed"
  exit 1
fi
```

## Signature File Format

Signatures are stored as Base64-encoded raw signature bytes:

```text
e5564300c360ac729086e2cc806e828a84877f1eb8e5d974653db1007d1024c58f7e844bb2f8fb1b74ca302a4ea0c44cfb6cb4e89d3b0e9ca5c4c7d5d4a08a3
```

Each signature is 64 bytes (128 Base64 characters when encoded).

## Key Management

### File Format

Private and public keys are stored in PEM format:

- `.pem` - Private key in PKCS#8 PEM format (for signing)
- `.pub.pem` - Public key in SPKI PEM format (for verification)

### Security Notes

- **Store private keys securely**: Protect `.pem` files with appropriate file permissions
- **Verify public keys**: Distribute your public key through a trusted channel
- **Key extraction**: Public key is derived from private key during signing

## Error Handling

The tool provides clear error messages for common issues:

| Error | Cause | Solution |
| ------- | ------- | ---------- |
| `Failed to read input file` | File not found or no read permissions | Check file path and permissions |
| `Unknown algorithm: <alg>` | Unsupported algorithm specified | Use `ed25519` |
| `signature verification failed` | Signature doesn't match file or public key | Verify using correct files and keys |
| `invalid base64 signature` | Corrupted signature file | Check `.sig` file integrity |
| `invalid PEM` | Invalid key file format | Regenerate keypair using `gen-key` |

## Performance

### Memory Usage

- Loads entire file into memory for SHA-512 hashing (suitable for files < 1 GB)

### Implementation Notes

- Uses ed25519_dalek for Ed25519 signing and verification
- SHA-512 used for prehashing file contents before signing
- Base64 encoding for signature storage

## Compatibility

- **RFC 8032**: Strictly follows RFC 8032 standard
- **Cross-platform**: Works identically on Windows, Linux, and macOS
- **Signature Interoperability**: Signatures can be verified with any RFC 8032-compliant tool

## Dependencies

Core cryptographic libraries:

- `ed25519-dalek` (2.2) - Ed25519 signing and verification
- `sha2` (0.10) - SHA-512 hashing

All dependencies are well-maintained and security-focused.

## Testing

Run the test suite:

```bash
cargo test
```

Tests include:

- RFC 8032 test vectors for both algorithms
- Negative tests (corrupted files, invalid signatures, etc.)
- Envelope validation
- Large file handling

## License

[View the License](LICENSE.md)

## Support

For issues, questions, or contributions, please refer to the project repository.
