#!/bin/sh
# Builds the Hermod server from this checkout and installs it as a systemd
# service running as its own user, hermod, on any systemd Linux.
# On Arch, the hermod-pkgbuilds repository makes a proper package instead.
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
    HERMOD_DEFAULT_CONFIG=/etc/hermod/hermod.toml cargo build --locked --release -p hermod-server-bin
    bin=${CARGO_TARGET_DIR:-target}/release/hermod-server
else
    # A release archive: the server is built already.
    bin=./hermod-server
fi

sudo install -m 755 "$bin" /usr/bin/hermod-server
sudo install -Dm 644 packaging/systemd/hermod.sysusers /usr/lib/sysusers.d/hermod.conf
sudo install -Dm 644 packaging/systemd/hermod.tmpfiles /usr/lib/tmpfiles.d/hermod.conf
sudo install -Dm 644 packaging/systemd/hermod.service /usr/lib/systemd/system/hermod.service
sudo systemd-sysusers
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/hermod.conf

config=/etc/hermod/hermod.toml
if sudo test -e "$config"; then
    echo "Keeping the existing $config."
else
    sudo hermod-server --config "$config" config init --domain "$domain"
    sudo sed -i 's|^path = "hermod.db"|path = "/var/lib/hermod/hermod.db"|' "$config"
    sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/hermod.conf
fi
sudo systemctl daemon-reload

cat <<END

Installed. Next:
  sudo -u hermod hermod-server user add yourname --admin
  sudo systemctl enable --now hermod
Put nginx in front for TLS: packaging/nginx.conf.
Open UDP port 7373 for QUIC, and for your Let's Encrypt certificate there
see packaging/certbot-deploy-hook.sh.
END
