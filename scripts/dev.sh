#!/bin/sh
# A local test server for development, kept in dev/ (ignored by git: its
# database, config and passwords never go into the repository).
#
#   scripts/dev.sh setup [--force]   build, write dev/heimdall.toml for
#                                    heimdall.test, make the test accounts
#   scripts/dev.sh run               run it on ws://127.0.0.1:7373
#   scripts/dev.sh accounts          show the test accounts and passwords
#   scripts/dev.sh add NAME [--admin]  one more test account
#   scripts/dev.sh reset --yes       delete dev/ entirely
#
# HEIMDALL_DEV_DIR picks another folder than dev/.
#
# Works in Git Bash on Windows too. The apps reach it as kim@heimdall.test:
# .test names and 127.0.0.1 are taken as a test server, without TLS.
set -eu
cd "$(dirname "$0")/.."

DEV=${HEIMDALL_DEV_DIR:-dev}
CONFIG=$DEV/heimdall.toml
ACCOUNTS=$DEV/test-accounts.txt
DOMAIN=heimdall.test
TARGET=${CARGO_TARGET_DIR:-target}
SERVER=$TARGET/debug/heimdall-server

usage() {
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

build() {
    cargo build --locked -p heimdall-server-bin
}

server() {
    "$SERVER" -c "$CONFIG" "$@"
}

# A random password of 24 lower-case letters, from the system's random source.
password() {
    LC_ALL=C tr -dc '[:lower:]' </dev/urandom | head -c 24
}

add_account() {
    name=$1
    shift
    pass=$(password)
    printf '%s\n' "$pass" | server user add "$name" --password-stdin "$@" >/dev/null
    role=""
    [ "${1:-}" = "--admin" ] && role=" (admin)"
    printf '%s@%s%s: %s\n' "$name" "$DOMAIN" "$role" "$pass" >>"$ACCOUNTS"
    echo "Made $name@$DOMAIN$role."
}

need_setup() {
    if [ ! -f "$CONFIG" ]; then
        echo "No test server yet. Run: scripts/dev.sh setup" >&2
        exit 1
    fi
}

case "${1:-}" in
setup)
    if [ -e "$DEV" ] && [ "${2:-}" != "--force" ]; then
        echo "$DEV/ is there already. Run it with: scripts/dev.sh run" >&2
        echo "To start again from nothing: scripts/dev.sh setup --force" >&2
        exit 1
    fi
    rm -rf "$DEV"
    mkdir -p "$DEV"
    build
    server config init --domain "$DOMAIN" >/dev/null
    : >"$ACCOUNTS"
    chmod 600 "$ACCOUNTS" 2>/dev/null || true
    add_account kim --admin
    add_account sam
    add_account ana
    echo
    echo "Test server ready in $DEV/ (not tracked by git)."
    echo "Passwords: $ACCOUNTS. Start it with: scripts/dev.sh run"
    ;;
run)
    need_setup
    build
    echo "Heimdall test server for $DOMAIN on ws://127.0.0.1:7373. Ctrl+C stops it." >&2
    exec "$SERVER" -c "$CONFIG"
    ;;
accounts)
    need_setup
    cat "$ACCOUNTS"
    ;;
add)
    need_setup
    [ -n "${2:-}" ] || usage 1
    name=$2
    shift 2
    add_account "$name" "$@"
    ;;
reset)
    if [ "${2:-}" != "--yes" ]; then
        echo "This deletes $DEV/: the test database, its accounts and their messages." >&2
        echo "Run: scripts/dev.sh reset --yes" >&2
        exit 1
    fi
    rm -rf "$DEV"
    echo "Deleted $DEV/."
    ;;
-h | --help | help | "")
    usage
    ;;
*)
    usage 1
    ;;
esac
