# TPP Integrity Toolkit for Node.js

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
	node packages/integrity-cli/dist/index.js generate-keys --private-out ./project/USER/to_server/node_private.pem --public-out ./project/USER/to_plc/node_public.pem
	```
2. Sign the payload file using the generated private key. The command hashes the payload with SHA-512 before creating a detached signature (Base64 text) written alongside the file by default:
	```bash
	node packages/integrity-cli/dist/index.js sign --input ./project/USER/to_plc/node_payload.bin --key ./project/USER/to_server/node_private.pem --signature ./project/USER/to_plc/node_payload.sig
	```
3. Verify the signature using the public key. Verification recomputes the SHA-512 digest and validates the Ed25519 signature:
	```bash
	node packages/integrity-cli/dist/index.js verify --input ./project/USER/to_plc/node_payload.bin --key ./project/USER/to_plc/node_public.pem --signature ./project/USER/to_plc/node_payload.sig
	```

All commands exit with a non-zero status code if an error occurs, so they can be chained in automation pipelines.


## Automation Studio demo flow

The Automation Studio demo runs a full round trip where the node signs a payload, the PLC verifies it, then generates its own key pair and signs a PLC payload for the node to validate.

1. Follow the local usage example above to generate the node key pair and sign `to_plc/node_payload.bin`. These USER files are packaged with the project so they transfer to ARsim alongside the application.
2. Transfer the project to ARsim (e.g., through Automation Studio's Transfer tool). The USER partition created during the build is copied to the simulation controller automatically.
3. In Automation Studio open the watch window for the `Node` task and set `Demo.Commands.Start := 1`. The state machine first verifies the node payload, then derives the PLC key pair at `to_plc/plc_private.pem` and `to_server/plc_public.pem`, and finally signs `to_server/plc_payload.bin`. It only advances to the final state when every function block reports `Done = TRUE` and `DemoVerify.Verified = TRUE`.
4. After the sequence reaches state `Demo.State = DEMO_COMPLETE` (all blocks idle), copy the generated PLC artifacts from `project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER` back to your workstation. Collect at least `to_server/plc_public.pem` and `to_server/plc_payload.sig` as well as the corresponding `to_server/plc_payload.bin` payload.
	```bash
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_server/plc_public.pem ./project/USER/to_server/plc_public.pem
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_server/plc_payload.sig ./project/USER/to_server/plc_payload.sig
	cp project/TppIntegrityToolkit/Temp/Simulation/Config1/X20CP0410/USER/to_server/plc_payload.bin ./project/USER/to_server/plc_payload.bin
	```
	
5. Verify the PLC-produced signature on the node using the CLI:
	```bash
	npm exec --workspace @tpp/integrity-cli -- tpp-integrity verify -- --input ./project/USER/to_server/plc_payload.bin --key ./project/USER/to_server/plc_public.pem --signature ./project/USER/to_server/plc_payload.sig
	```
	or
	```bash
	node packages/integrity-cli/dist/index.js verify --input ./project/USER/to_server/plc_payload.bin --key ./project/USER/to_server/plc_public.pem --signature ./project/USER/to_server/plc_payload.sig
	```

If the final verification succeeds, the full Node.js <-> PLC signing loop is validated end to end.

