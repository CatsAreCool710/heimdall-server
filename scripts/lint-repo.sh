#!/bin/sh
# Repository checks beyond the Rust code: secrets anywhere in the history
# (gitleaks), the shell scripts and hooks (shellcheck), and the CI
# workflows (actionlint). check.sh runs this; a tool that is not installed
# is skipped with a note, unless LINT_REQUIRE=1 (as in CI).
set -eu
cd "$(dirname "$0")/.."

missing=0
skip() {
    echo "lint-repo: $1 is not installed, so $2 is not checked here (CI checks it)." >&2
    missing=1
}

if command -v gitleaks >/dev/null 2>&1; then
    # gitleaks reads the history through git, and when git cannot read it
    # (a worktree whose .git file names another system's path) it logs the
    # error, checks nothing and still exits 0. So git must read it first.
    if ! git log -1 --format=%H >/dev/null 2>&1; then
        echo "lint-repo: git cannot read this checkout's history, so gitleaks cannot check it. Run this where git can, or set GIT_DIR and GIT_WORK_TREE." >&2
        exit 1
    fi
    gitleaks git . --no-banner --redact --log-level warn
else
    skip gitleaks "the history for secrets"
fi

if command -v shellcheck >/dev/null 2>&1; then
    shellcheck scripts/*.sh .githooks/*
else
    skip shellcheck "the shell scripts"
fi

if command -v actionlint >/dev/null 2>&1; then
    actionlint
else
    skip actionlint "the CI workflows"
fi

if [ "$missing" = 1 ] && [ "${LINT_REQUIRE:-0}" = 1 ]; then
    echo "lint-repo: LINT_REQUIRE=1 and a tool is missing." >&2
    exit 1
fi
