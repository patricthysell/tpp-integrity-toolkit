# @tpp/integrity-cli

Command-line interface for the tpp integrity toolkit built on Ed25519 signatures. Signatures apply to the SHA-512 digest of each file so large artifacts can be processed in chunks.

## Installation

Use the CLI directly with `npx` or `npm exec` without installing it globally:

```bash
npx @tpp/integrity-cli --help
```

Add it as a workspace dependency if you prefer a fixed version:

```bash
npm install --save-dev @tpp/integrity-cli
```

## Usage

```bash
npx @tpp/integrity-cli sign --input ./artifact.bin --key ./private.pem --signature ./artifact.sig
```

```bash
npx @tpp/integrity-cli verify --input ./artifact.bin --key ./public.pem --signature ./artifact.sig
```

```bash
npx @tpp/integrity-cli generate-keys --private-out ./private.pem --public-out ./public.pem
```

Run `tpp-integrity --help` for additional options.

### Notes

- The tool streams files to compute a SHA-512 digest before signing, minimizing memory pressure for large artifacts.
- Verification recomputes the digest, which aligns with chunked validation flows in Automation Runtime environments.
