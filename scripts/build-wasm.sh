#!/bin/sh
# Builds the OPAQUE password client for the web pages: the
# heimdall-opaque-wasm crate compiled to WebAssembly, and its JavaScript
# glue made by wasm-bindgen. The results go in crates/heimdall-web/assets,
# which is committed, so building the server does not need any of this.
# Run it again after changing heimdall-opaque or heimdall-opaque-wasm (or
# the wasm-bindgen version), and commit the new files.
#
# Needs: rustup target add wasm32-unknown-unknown
# and wasm-bindgen-cli at the version heimdall-opaque-wasm pins; it is
# installed into the build folder if missing.
set -eu
cd "$(dirname "$0")/.."

WASM_BINDGEN_VERSION=0.2.130
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
OUT=crates/heimdall-web/assets

rustup target add wasm32-unknown-unknown >/dev/null 2>&1 || true

BINDGEN="$TARGET_DIR/tools/bin/wasm-bindgen"
if ! "$BINDGEN" --version 2>/dev/null | grep -q " $WASM_BINDGEN_VERSION\$"; then
    cargo install --locked --root "$TARGET_DIR/tools" \
        wasm-bindgen-cli --version "=$WASM_BINDGEN_VERSION"
fi

cargo build --locked --release -p heimdall-opaque-wasm --target wasm32-unknown-unknown

# "no-modules": a classic script defining one global, so the page can load
# it with a plain <script src integrity=...> under a strict policy.
"$BINDGEN" --target no-modules --no-typescript --remove-name-section \
    --remove-producers-section --out-dir "$OUT" --out-name opaque \
    "$TARGET_DIR/wasm32-unknown-unknown/release/heimdall_opaque_wasm.wasm"

ls -l "$OUT/opaque.js" "$OUT/opaque_bg.wasm"
echo "Built. The web crate includes these files; commit them."
