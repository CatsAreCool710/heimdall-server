#!/bin/sh
# Everything CI checks, run here: formatting, lints and tests. The pre-push
# hook runs this, so nothing that fails it gets pushed.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
# Check resolved constructors even if a production crate imports an alias.
# The protocol's compile-fail fixtures exercise this same deny list.
# The CLI derive generates an allow for the entire Clippy style group.
# The library forbids overrides. No workspace target can depend directly
# on the upstream constructors, even through a Cargo dependency alias.
deps=$(cargo tree --locked --workspace --all-features --depth 1 --prefix depth --edges normal,build)
if printf '%s\n' "$deps" | grep -E '^1openmls([_-]| )' >/dev/null; then
    echo "Use the protocol's typed verifier and Remove signer." >&2
    exit 1
fi
export CLIPPY_CONF_DIR="$PWD/protocol/crates/hermod-proposer"
cargo clippy --locked --workspace --all-targets -- -D clippy::disallowed_methods -D warnings
# The server without its web pages must build too.
cargo clippy --locked -p hermod-server-bin --all-targets --no-default-features -- -D clippy::disallowed_methods -D warnings
cargo test --locked --workspace
# Secrets, shell scripts and CI workflows (tools not installed are skipped).
scripts/lint-repo.sh
