#!/bin/sh
# Makes the source release of the commit checked out: the repository and
# its submodules (git archive, so only tracked files), as
# dist/NAME-VERSION-src.tar.gz with a .sha256 beside it. The same commit
# always gives the same archive: files in name order, owned by root, dated
# at the commit.
set -eu
cd "$(dirname "$0")/.."

name=$(basename "$(git rev-parse --show-toplevel)")
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
prefix=$name-$version
stamp=$(git log -1 --format=%cI HEAD)

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

git archive --format=tar --prefix="$prefix/" HEAD | tar -x -C "$stage"
if [ -f .gitmodules ]; then
    git config -f .gitmodules --get-regexp '\.path$' | while read -r _ path; do
        git -C "$path" archive --format=tar --prefix="$prefix/$path/" HEAD | tar -x -C "$stage"
    done
fi

mkdir -p dist
archive=dist/$prefix-src.tar.gz
tar --sort=name --mtime="$stamp" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - "$prefix" | gzip -n -9 >"$archive"
(cd dist && sha256sum "$prefix-src.tar.gz" >"$prefix-src.tar.gz.sha256")
echo "Made $archive"
