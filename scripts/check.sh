#!/bin/sh
# Everything CI checks, run here: formatting, lints and tests. The pre-push
# hook runs this, so nothing that fails it gets pushed.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
# The server without its web pages must build too.
cargo clippy --locked -p heimdall-server-bin --all-targets --no-default-features -- -D warnings
cargo test --locked --workspace
# Secrets, shell scripts and CI workflows (tools not installed are skipped).
scripts/lint-repo.sh
