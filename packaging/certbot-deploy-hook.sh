#!/bin/sh
# Hands a renewed Let's Encrypt certificate to Heimdall's QUIC listener.
#
# Let's Encrypt keeps private keys readable by root only, and Heimdall runs
# as its own user, so this copies the files where that user can read them.
# The server notices the new files within ten minutes; no restart needed.
#
# Install (as root), and run it once by hand with your server's
# certificate name, which it keeps in /etc/heimdall/tls/cert-name:
#   install -m755 certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/heimdall
#   HEIMDALL_CERT_NAME=heimdall.example.org /etc/letsencrypt/renewal-hooks/deploy/heimdall
# and in /etc/heimdall/heimdall.toml:
#   [quic]
#   cert = "/etc/heimdall/tls/fullchain.pem"
#   key = "/etc/heimdall/tls/privkey.pem"
#
# certbot then runs it after every renewal of any certificate on the host,
# with RENEWED_LINEAGE set but not HEIMDALL_CERT_NAME: the kept name says
# which renewal is Heimdall's, and the others are left alone.
set -eu

dir=/etc/heimdall/tls
name_file="$dir/cert-name"

if [ -n "${HEIMDALL_CERT_NAME:-}" ]; then
    install -d -m750 -o root -g heimdall "$dir"
    printf '%s\n' "$HEIMDALL_CERT_NAME" > "$name_file"
fi
name=""
if [ -f "$name_file" ]; then
    name=$(head -n 1 "$name_file")
fi
case "$name" in
    "" | */* | .*)
        echo "No certificate name in $name_file: run this once with HEIMDALL_CERT_NAME=your.certificate.name" >&2
        exit 1
        ;;
esac

lineage="${RENEWED_LINEAGE:-/etc/letsencrypt/live/$name}"
# Only the certificate Heimdall uses, when certbot renews several.
if [ "$(basename "$lineage")" != "$name" ]; then
    exit 0
fi
if [ ! -f "$lineage/fullchain.pem" ]; then
    echo "No certificate at $lineage: is $name the name certbot knows it by (certbot certificates)?" >&2
    exit 1
fi

install -d -m750 -o root -g heimdall "$dir"
# Written under temporary names, then renamed, so the server never reads a
# half-written pair.
install -m640 -o root -g heimdall "$lineage/fullchain.pem" "$dir/.fullchain.pem"
install -m640 -o root -g heimdall "$lineage/privkey.pem" "$dir/.privkey.pem"
mv -f "$dir/.privkey.pem" "$dir/privkey.pem"
mv -f "$dir/.fullchain.pem" "$dir/fullchain.pem"
