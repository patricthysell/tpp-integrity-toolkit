# tpp-integrity-toolkit

Practical tools for digital integrity and authenticity delivered as an npm workspaces monorepo.

## Structure

- Root workspace orchestrates shared tooling and scripts.
- `packages/integrity-signing` offers reusable TypeScript APIs for signing and verifying files with detached Ed25519 signatures over SHA-512 digests.
- `packages/integrity-cli` exposes the signing capabilities and key management as a `tpp-integrity` command-line utility built on the shared library.

## Getting started

1. Install dependencies:
	```bash
	npm install
	```
2. Build all packages:
	```bash
	npm run build
	```
3. Explore individual package READMEs for usage details.

> Requires Node.js 18 or newer.

## Example workflow

The commands below assume the toolkit has been installed and built as outlined above.

1. Prepare directories and sample payload:
	```bash
	mkdir -p ./demo
	echo "hello integrity" > ./demo/payload.bin
	```
2. Generate an Ed25519 key pair (private + public PEM files):
	```bash
	 npm exec --workspace @tpp/integrity-cli -- tpp-integrity generate-keys -- --private-out ./demo/private.pem --public-out ./demo/public.pem
	```
3. Sign the payload file using the generated private key. The command hashes the payload with SHA-512 before creating a detached signature (Base64 text) written alongside the file by default:
	```bash
	 npm exec --workspace @tpp/integrity-cli -- tpp-integrity sign -- --input ./demo/payload.bin --key ./demo/private.pem --signature ./demo/payload.sig
	```
4. Verify the signature using the public key. Verification recomputes the SHA-512 digest and validates the Ed25519 signature:
	```bash
	 npm exec --workspace @tpp/integrity-cli -- tpp-integrity verify -- --input ./demo/payload.bin --key ./demo/public.pem --signature ./demo/payload.sig
	```

All commands exit with a non-zero status code if an error occurs, so they can be chained in automation pipelines.
