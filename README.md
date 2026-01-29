# tpp-integrity-toolkit

Practical tools for digital integrity and authenticity

This toolkit provides TypeScript APIs and a command-line interface for signing and verifying files using detached Ed25519 signatures over SHA-512 digests.
It allows secure integrity checks and authenticity validation of files exchanged between the B&R Automation Runtime system and edge/cloud environments.

The Automation Studio library `TppSign` implements monocypher-4.0.2 from [monocypher.org](https://monocypher.org) to provide Ed25519 signing, key generation and verification capabilities on B&R controllers.

Monocypher 4.0.2 source:
https://github.com/LoupVaillant/Monocypher/releases/tag/4.0.2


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

## Local usage example

The commands below assume the toolkit has been installed and built as outlined above.

1. Generate an Ed25519 key pair (private + public PEM files):
	```bash
	npm exec --workspace @tpp/integrity-cli -- tpp-integrity generate-keys -- --private-out ./USER/to_node/node_private.pem --public-out ./USER/to_plc/node_public.pem
	```
2. Sign the payload file using the generated private key. The command hashes the payload with SHA-512 before creating a detached signature (Base64 text) written alongside the file by default:
	```bash
	npm exec --workspace @tpp/integrity-cli -- tpp-integrity sign -- --input ./USER/to_plc/node_payload.bin --key ./USER/to_node/node_private.pem --signature ./USER/to_plc/node_payload.sig
	```
3. Verify the signature using the public key. Verification recomputes the SHA-512 digest and validates the Ed25519 signature:
	```bash
	npm exec --workspace @tpp/integrity-cli -- tpp-integrity verify -- --input ./USER/to_plc/node_payload.bin --key ./USER/to_plc/node_public.pem --signature ./USER/to_plc/node_payload.sig
	```

All commands exit with a non-zero status code if an error occurs, so they can be chained in automation pipelines.


## Automation Studio demo flow

The Automation Studio demo runs a full round trip where the node signs a payload, the PLC verifies it, then generates its own key pair and signs a PLC payload for the node to validate.

1. Follow the local usage example above to generate the node key pair and sign `to_plc/node_payload.bin`. These USER files are packaged with the project so they transfer to ARsim alongside the application.
2. Transfer the project to ARsim (e.g., through Automation Studio's Transfer tool). The USER partition created during the build is copied to the simulation controller automatically.
3. In Automation Studio open the watch window for the Demo task and set `DemoState := 1`. The state machine first verifies the node payload, then derives the PLC key pair at `to_plc/plc_private.pem` and `to_node/plc_public.pem`, and finally signs `to_node/plc_payload.bin`. It only advances to the final state when every function block reports `Done = TRUE` and `DemoVerify.Verified = TRUE`.
4. After the sequence reaches state 90 (all blocks idle), copy the generated PLC artifacts from `project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER` back to your workstation. Collect at least `to_node/plc_public.pem` and `to_node/plc_payload.sig` as well as the corresponding `to_node/plc_payload.bin` payload.
	```bash
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_node/plc_public.pem ./USER/to_node/plc_public.pem
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_node/plc_payload.sig ./USER/to_node/plc_payload.sig
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_node/plc_payload.bin ./USER/to_node/plc_payload.bin
	```
	
5. Verify the PLC-produced signature on the node using the CLI:
	```bash
	npm exec --workspace @tpp/integrity-cli -- tpp-integrity verify -- --input ./USER/to_node/plc_payload.bin --key ./USER/to_node/plc_public.pem --signature ./USER/to_node/plc_payload.sig
	```

If the final verification succeeds, the full Node.js ↔ PLC signing loop is validated end to end.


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
