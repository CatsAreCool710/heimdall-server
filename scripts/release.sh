#!/bin/sh
# Makes a release on main: sets the version, writes the changelog, commits
# and tags. First merge dev into main (by pull request), then, on main:
#
#   scripts/release.sh          the next version, worked out from the commits
#   scripts/release.sh 0.2.0    a version of your choosing
#
# then push: git push --follow-tags, and bring dev up to date:
# git switch dev && git merge main && git push
set -eu
cd "$(dirname "$0")/.."

command -v git-cliff >/dev/null || {
    echo "Needs git-cliff: cargo install --locked git-cliff" >&2
    exit 1
}
[ "$(git branch --show-current)" = main ] || {
    echo "Releases are made on main." >&2
    exit 1
}
[ -z "$(git status --porcelain)" ] || {
    echo "Commit or stash your changes first." >&2
    exit 1
}

version=${1:-$(git cliff --bumped-version 2>/dev/null | sed 's/^v//')}
case "$version" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "Not a version: $version" >&2; exit 1 ;;
esac
if git rev-parse -q --verify "refs/tags/v$version" >/dev/null; then
    echo "v$version already exists." >&2
    exit 1
fi

scripts/check.sh

# The one version, in [workspace.package]; every crate inherits it.
sed -i "0,/^version = \".*\"/s//version = \"$version\"/" Cargo.toml
cargo update --workspace --offline >/dev/null 2>&1 || cargo update --workspace
git cliff --unreleased --tag "v$version" --prepend CHANGELOG.md
# Notes written by hand under "## [Unreleased]" become part of this release.
sed -i '/^## \[Unreleased\]$/d' CHANGELOG.md

git add Cargo.toml Cargo.lock CHANGELOG.md
git commit -m "chore(release): v$version"
git tag -a "v$version" -m "Heimdall server v$version"
echo "Made v$version. Now: git push --follow-tags, then merge main into dev."
