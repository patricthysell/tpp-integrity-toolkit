# @tpp/integrity-signing

TypeScript helpers for signing and verifying files with detached RSA signatures.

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

Signatures are written as Base64 text files using the `.sig` suffix by default. Override the path by passing `signaturePath` in the options object.
