#!/bin/sh
# Everything CI checks, run here: formatting, lints and tests. The pre-push
# hook runs this, so nothing that fails it gets pushed.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
