#!/bin/sh
# Hands a renewed Let's Encrypt certificate to Heimdall's QUIC listener.
#
# Let's Encrypt keeps private keys readable by root only, and Heimdall runs
# as its own user, so this copies the files where that user can read them.
# The server notices the new files within ten minutes; no restart needed.
#
# Install (as root), with your server's certificate name:
#   install -m755 certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/heimdall
#   HEIMDALL_CERT_NAME=heimdall.example.org /etc/letsencrypt/renewal-hooks/deploy/heimdall
# and in /etc/heimdall/heimdall.toml:
#   [quic]
#   cert = "/etc/heimdall/tls/fullchain.pem"
#   key = "/etc/heimdall/tls/privkey.pem"
#
# certbot runs it after every renewal with RENEWED_LINEAGE set; the first
# time, run it by hand as above.
set -eu

name="${HEIMDALL_CERT_NAME:-}"
lineage="${RENEWED_LINEAGE:-/etc/letsencrypt/live/$name}"
if [ ! -f "$lineage/fullchain.pem" ]; then
    echo "No certificate at $lineage: set HEIMDALL_CERT_NAME" >&2
    exit 1
fi
# Only the certificate Heimdall uses, when certbot renews several.
if [ -n "$name" ] && [ "$(basename "$lineage")" != "$name" ]; then
    exit 0
fi

dir=/etc/heimdall/tls
install -d -m750 -o root -g heimdall "$dir"
# Written under temporary names, then renamed, so the server never reads a
# half-written pair.
install -m640 -o root -g heimdall "$lineage/fullchain.pem" "$dir/.fullchain.pem"
install -m640 -o root -g heimdall "$lineage/privkey.pem" "$dir/.privkey.pem"
mv -f "$dir/.privkey.pem" "$dir/privkey.pem"
mv -f "$dir/.fullchain.pem" "$dir/fullchain.pem"
