#!/bin/sh
# Sets up a fresh clone for development. Run once (on Windows, in Git Bash).
set -eu
cd "$(dirname "$0")/.."

# The hooks in .githooks: formatting before each commit, the commit message
# format, and the full check before each push.
git config core.hooksPath .githooks

# The protocol submodule: fetch it, keep it in step on checkout and pull,
# and refuse to push a commit that points at a protocol commit that is not
# pushed yet.
git submodule update --init
git config submodule.recurse true
git config push.recurseSubmodules check

# Work happens on dev; main only gets releases.
if git show-ref --verify --quiet refs/heads/dev && [ "$(git branch --show-current)" = main ]; then
    git switch dev
fi

echo "Ready. Branch from dev, commit as Conventional Commits, and push."
echo "Useful tools: cargo install --locked cargo-edit cargo-deny sqlx-cli"
echo "For the lint checks: gitleaks, shellcheck and actionlint (see CONTRIBUTING.md)."
