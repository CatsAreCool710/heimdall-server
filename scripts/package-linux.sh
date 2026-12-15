#!/bin/sh
# Builds the server for Linux and packs it with what installing it needs:
#
#   dist/hermod-server-VERSION-linux-ARCH.tar.gz   (and a .sha256)
#
# ARCH is the machine's own (uname -m): x86_64, or aarch64 on 64-bit ARM
# such as a Raspberry Pi. CI builds both.
#
# Unpack it and run scripts/install.sh DOMAIN from inside, as for a
# checkout: it installs the built server instead of building one.
set -eu
cd "$(dirname "$0")/.."

[ -f protocol/Cargo.toml ] || git submodule update --init
target=${CARGO_TARGET_DIR:-target}

HERMOD_DEFAULT_CONFIG=/etc/hermod/hermod.toml \
    cargo build --locked --release -p hermod-server-bin
# The version the build was named, such as 0.1.1-dev.57 (hermod-build).
version=$("$target/release/hermod-server" -V | cut -d' ' -f2)
name=hermod-server-$version-linux-$(uname -m)

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
root=$stage/$name
mkdir -p "$root/scripts" "$root/packaging" "$root/docs"
install -m 755 "$target/release/hermod-server" "$root/"
install -m 755 scripts/install.sh "$root/scripts/"
cp -R packaging/systemd packaging/nginx.conf packaging/certbot-deploy-hook.sh "$root/packaging/"
# The protocol's privacy and encryption documents, which the Arch
# packages built from this download install (hermod-pkgbuilds).
install -m 644 protocol/docs/privacy.md protocol/docs/encryption.md "$root/docs/"
cp README.md CHANGELOG.md LICENSE "$root/"

mkdir -p dist
tar -C "$stage" --owner=0 --group=0 -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
echo "Made dist/$name.tar.gz"
