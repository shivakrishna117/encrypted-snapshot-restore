#!/usr/bin/env bash
# Build the Rust tools (snaptool, uffd-handler) in release mode and run the unit tests.
# Binaries land in ~/ss-target/release (building on /mnt/c is slow, so the target dir is in WSL).
set -euo pipefail
source "$HOME/.cargo/env"
export CARGO_TARGET_DIR="$HOME/ss-target"
cd "$(dirname "$0")/../rust"
cargo build --release "$@"
cargo test --release --quiet
ls -la "$CARGO_TARGET_DIR/release/snaptool" "$CARGO_TARGET_DIR/release/uffd_handler"
