# tpp-integrity-toolkit

Practical tools for digital integrity and authenticity

This toolkit provides TypeScript APIs and a command-line interface for signing and verifying files using detached Ed25519 signatures over SHA-512 digests.
It allows secure integrity checks and authenticity validation of files exchanged between the B&R Automation Runtime system and edge/cloud environments.

The Automation Studio library `TppSign` implements monocypher-4.0.2 from [monocypher.org](https://monocypher.org) to provide Ed25519 signing, key generation and verification capabilities on B&R controllers.

Monocypher 4.0.2 source:
https://github.com/LoupVaillant/Monocypher/releases/tag/4.0.2


## Project status

`tpp-integrity-toolkit` is an **independent open-source research and engineering project** created by **Patric Thysell / The Passionate Programmer**.

The toolkit is published to support engineers working with **B&R Automation systems**, especially in contexts where **software transparency**, **artifact integrity**, and **authenticity verification** are important.

The project is shared publicly to:

- demonstrate practical CRA-relevant integrity tooling approaches
- support engineering transparency
- help the community explore cross-environment signing and verification workflows

This repository is **not maintained as a commercial software product** and should not be interpreted as such.

The author does **not sell this toolkit as a product** and does **not operate a commercial support service for the codebase**.


## Regulatory context

This toolkit demonstrates techniques that can support compliance activities under frameworks such as:

- EU Cyber Resilience Act (CRA)
- IEC 62443
- NIS2
- internal security governance

The toolkit can generate artifacts such as:

- detached signature files
- key material for signing and verification workflows
- verification outcomes and integrity evidence for transferred files

These artifacts may help organizations **collect evidence** related to software integrity and diagnostics workflows.

However:

**This repository is not itself a compliance solution and does not constitute regulatory guidance or certification tooling.**

Organizations remain responsible for their own CRA compliance assessments and implementation decisions.

For background material, videos, and references related to CRA and B&R systems:

https://thepassionateprogrammer.com/services/050_cra


## License

This project is released under the **MIT License**.

The MIT license allows broad reuse, including modification and redistribution.

Users remain responsible for evaluating the toolkit for their own regulatory, operational, or commercial use.


## Support policy

This repository is shared **as-is**.

Support for the code itself is **not guaranteed**.

Issues may be created in the repository and will be reviewed **as time permits**.

### Primary community support

The primary place for discussion and knowledge sharing around B&R engineering topics is the **B&R Engineering Community**:

https://community.br-automation.com/

Engineers working with B&R systems are encouraged to ask questions and share experiences there.

### Official platform support

For platform-level questions regarding B&R Automation systems, users should contact their **local B&R subsidiary or support organization**.


## Commercial integration

Organizations that wish to integrate the toolkit into internal workflows or products are free to do so under the MIT license.

However, the repository author **does not provide commercial support contracts for the codebase itself**.

For organizations seeking **CRA expertise, system transparency strategies, or regulatory interpretation**, consultancy can be requested here:

https://thepassionateprogrammer.com/contact?topic=cra

or via LinkedIn:

https://www.linkedin.com/in/patric-thysell-28a57060


## Project policies

Additional documentation describing project scope and responsible security disclosure:

- [PROJECT_SCOPE.md](PROJECT_SCOPE.md) — Defines the purpose and boundaries of the project
- [SECURITY.md](SECURITY.md) — How to responsibly report security issues


## Project structure

The toolkit consists of three main components:
- **Automation Studio library** (`TppSign`): B&R Automation Runtime library for Ed25519 signing and verification, as well as key generation.

- **Shared TypeScript library** (`@tpp/integrity-signing`): Reusable APIs for file hashing, signing, and verification using Ed25519 signatures over SHA-512 digests.
	- **Command-line interface** (`tpp-integrity-cli`): A Node.js-based CLI tool for signing and verifying files using the shared TypeScript library.
	- Read [Node.js CLI usage instructions](./README_NODE.md) for details on how to use the CLI tool.

- **Rust command-line interface** (`edsign`): A Rust-based CLI tool for signing and verifying files, providing a compiled implementation using the same underlying algorithms, eg in combination with the Automation Studio build process.
	- Read [Rust CLI usage instructions](./README_RUST.md) for details on how to build and use the Rust CLI tool.


### Folder structure

```
# AutomationStudio
- project
  - TppIntegrityToolkit (Automation Studio project)
	- src (Automation Studio library source)

# Node.js
- package.json (Node.js package manifest)
- packages
	- integrity-signing (Shared TypeScript library)
	- tpp-integrity-cli (Node.js CLI tool)

# Rust
- Cargo.toml (Rust project manifest)
- src (Rust CLI source)
- scripts (Build and powershell execution scripts for Rust CLI)
```




## Security design and scope

This toolkit is intentionally scoped to **integrity and authenticity**, not transport security or access control.

### Threat model (in scope)

* Detection of accidental or malicious modification of files in transit or at rest
* Authentication of the producer of a file via asymmetric cryptographic signatures
* End-to-end verification between heterogeneous environments (Node.js ↔ PLC)

### Out of scope

* Confidentiality (encryption of file contents)
* Secure transport (TLS, VPNs, network security)
* Key distribution policies beyond local provisioning
* Runtime access control and user authentication

### Design principles

* **Hash-then-sign**: Large payloads are streamed and hashed incrementally (SHA-512), and only the fixed-size digest is signed.
* **Detached signatures**: Signatures are stored separately from payloads to allow independent transport and inspection.
* **Deterministic signing**: Ed25519 is used to avoid reliance on runtime randomness during signing.
* **Minimal runtime surface**: The PLC-side implementation avoids dynamic loading, file-system-dependent crypto modules, and TLS stacks.

### Algorithm choices

* Hash algorithm: SHA-512
* Signature algorithm: Ed25519
* Encoding: Base64 for signature artifacts

These algorithms are widely standardized, well-reviewed, and supported across both modern Node.js runtimes and constrained industrial controllers.

### Key handling assumptions

* Private keys are treated as confidential and never leave their originating environment.
* Public keys are considered distributable artifacts.
* Key generation may occur on either side (Node or PLC), depending on the deployment model.

### Failure behavior

* Any verification failure results in a hard negative result.
* No partial or degraded “success” states are permitted.
* All verification commands exit with non-zero status on failure.

This explicit scoping is intentional and allows the toolkit to be used as a building block within larger secure systems without over-claiming responsibility.
