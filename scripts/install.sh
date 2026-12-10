#!/bin/sh
# Builds the Heimdall server from this checkout and installs it as a systemd
# service running as its own user, heimdall, on any systemd Linux.
# On Arch, packaging/arch/PKGBUILD makes a proper package instead.
# From a release archive (scripts/package-linux.sh), it installs the server
# in the archive instead of building one.
#
#   scripts/install.sh ptt.example.org
#
# Run it as yourself; it asks for sudo when installing.
set -eu

domain=${1:-}
if [ -z "$domain" ]; then
    echo "usage: $0 DOMAIN   (the domain users are addressed under, as in kim@DOMAIN)" >&2
    exit 2
fi
cd "$(dirname "$0")/.."

if [ -f Cargo.toml ]; then
    if [ ! -f protocol/Cargo.toml ]; then
        git submodule update --init
    fi
    HEIMDALL_DEFAULT_CONFIG=/etc/heimdall/heimdall.toml cargo build --locked --release -p heimdall-server-bin
    bin=${CARGO_TARGET_DIR:-target}/release/heimdall-server
else
    # A release archive: the server is built already.
    bin=./heimdall-server
fi

sudo install -m 755 "$bin" /usr/bin/heimdall-server
sudo install -Dm 644 packaging/systemd/heimdall.sysusers /usr/lib/sysusers.d/heimdall.conf
sudo install -Dm 644 packaging/systemd/heimdall.tmpfiles /usr/lib/tmpfiles.d/heimdall.conf
sudo install -Dm 644 packaging/systemd/heimdall.service /usr/lib/systemd/system/heimdall.service
sudo systemd-sysusers
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/heimdall.conf

config=/etc/heimdall/heimdall.toml
if sudo test -e "$config"; then
    echo "Keeping the existing $config."
else
    sudo heimdall-server --config "$config" config init --domain "$domain"
    sudo sed -i 's|^path = "heimdall.db"|path = "/var/lib/heimdall/heimdall.db"|' "$config"
    sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/heimdall.conf
fi
sudo systemctl daemon-reload

cat <<END

Installed. Next:
  sudo -u heimdall heimdall-server user add yourname --admin
  sudo systemctl enable --now heimdall
Put nginx in front for TLS: packaging/nginx.conf.
Open UDP port 7373 for QUIC, and for your Let's Encrypt certificate there
see packaging/certbot-deploy-hook.sh.
END
