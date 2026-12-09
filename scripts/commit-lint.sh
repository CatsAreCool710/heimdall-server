#!/bin/sh
# Checks commit messages follow Conventional Commits
# (https://www.conventionalcommits.org): the changelog and the next version
# number are worked out from them.
#
#   scripts/commit-lint.sh --file MSGFILE   the commit-msg hook
#   scripts/commit-lint.sh RANGE            CI: every commit in RANGE
set -eu

types='feat|fix|perf|refactor|docs|test|build|ci|chore|style|revert'
pattern="^($types)(\([a-z0-9._/-]+\))?!?: [^ ]"

ok() {
    case "$1" in
        "Merge "* | "Revert "* | "fixup! "* | "squash! "* | "amend! "*) return 0 ;;
    esac
    printf '%s\n' "$1" | grep -Eq "$pattern"
}

explain() {
    cat >&2 <<'END'
Write the subject as TYPE(SCOPE): what changed, for example
  feat(rooms): let channel admins take the floor
  fix: keep the talk key working after reconnecting
Types: feat fix perf refactor docs test build ci chore style revert.
A ! after the type or scope marks a breaking change: feat(proto)!: ...
END
}

if [ "${1:-}" = "--file" ]; then
    subject=$(grep -v '^#' "$2" | head -n 1)
    if ! ok "$subject"; then
        echo "commit-msg: \"$subject\" is not a Conventional Commit." >&2
        explain
        exit 1
    fi
    exit 0
fi

bad=0
for commit in $(git rev-list --no-merges "$1"); do
    subject=$(git log -1 --format=%s "$commit")
    if ! ok "$subject"; then
        echo "$(git rev-parse --short "$commit"): \"$subject\"" >&2
        bad=1
    fi
done
if [ "$bad" -ne 0 ]; then
    echo "These commits are not Conventional Commits." >&2
    explain
    exit 1
fi
