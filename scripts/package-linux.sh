#!/bin/sh
# Builds the server for Linux and packs it with what installing it needs:
#
#   dist/heimdall-server-VERSION-linux-ARCH.tar.gz   (and a .sha256)
#
# Unpack it and run scripts/install.sh DOMAIN from inside, as for a
# checkout: it installs the built server instead of building one.
set -eu
cd "$(dirname "$0")/.."

[ -f protocol/Cargo.toml ] || git submodule update --init
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
name=heimdall-server-$version-linux-$(uname -m)
target=${CARGO_TARGET_DIR:-target}

HEIMDALL_DEFAULT_CONFIG=/etc/heimdall/heimdall.toml \
    cargo build --locked --release -p heimdall-server-bin

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
root=$stage/$name
mkdir -p "$root/scripts" "$root/packaging"
install -m 755 "$target/release/heimdall-server" "$root/"
install -m 755 scripts/install.sh "$root/scripts/"
cp -r packaging/systemd packaging/nginx.conf packaging/certbot-deploy-hook.sh "$root/packaging/"
cp README.md CHANGELOG.md "$root/"

mkdir -p dist
tar -C "$stage" --owner=0 --group=0 -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
echo "Made dist/$name.tar.gz"
