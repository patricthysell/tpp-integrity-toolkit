# @tpp/integrity-signing

TypeScript helpers for signing and verifying files with detached Ed25519 signatures over SHA-512 digests.

## Installation

```bash
npm install @tpp/integrity-signing
```

## Usage

```ts
import { signFile, verifyFile } from "@tpp/integrity-signing";

const signaturePath = await signFile("./artifact.bin", privateKeyPem);
const isValid = await verifyFile("./artifact.bin", publicKeyPem);
```

Signatures are written as Base64 text files using the `.sig` suffix by default. Each call streams the file, computes a SHA-512 digest, and signs or verifies that digest. Override the output path by passing `signaturePath` in the options object.
