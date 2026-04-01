#!/usr/bin/env bash
set -euo pipefail

cargo clean
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build
cargo build --target x86_64-pc-windows-gnu
