
#!/usr/bin/env bash
cargo build
./target/debug/edsign verify --input ./tests/payload/node_payload.bin --sig ./tests/payload/node_payload.sig --pem ./tests/payload/node_public.pem