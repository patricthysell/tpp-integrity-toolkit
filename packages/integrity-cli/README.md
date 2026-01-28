# @tpp/integrity-cli

Command-line interface for the tpp integrity toolkit.

## Installation

```bash
npm install -g @tpp/integrity-cli
```

## Usage

```bash
tpp-integrity sign --input ./artifact.bin --key ./private.pem --signature ./artifact.sig
```

```bash
tpp-integrity verify --input ./artifact.bin --key ./public.pem --signature ./artifact.sig
```

```bash
tpp-integrity generate-keys --private-out ./private.pem --public-out ./public.pem --modulus-length 4096
```

Run `tpp-integrity --help` for additional options.
