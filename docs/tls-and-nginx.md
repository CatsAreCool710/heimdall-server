# TLS, nginx and QUIC

The apps reach a Heimdall server two ways, and each gets its TLS
differently:

- **QUIC** over UDP, the apps' first choice. A lost bit of audio is
  skipped instead of holding up the rest, and a phone moving from Wi-Fi to
  mobile data keeps its connection. QUIC cannot go through nginx, so the
  server takes it itself, on UDP port 7373 by default, and does its own
  TLS.
- **The WebSocket** over TCP, when UDP is blocked. It stays behind nginx,
  with the web pages and the discovery document, and nginx does the TLS.

Either way the TLS is 1.3, and what is said is end-to-end encrypted inside
it. The server itself speaks only plain HTTP on TCP, so never expose
`server.bind` to the network: put nginx in front.

## How the apps find the server

People type only their address, such as `kim@example.org`. The apps fetch
`https://example.org/.well-known/heimdall`, the discovery document, which
says where to connect:

| Field | Meaning |
|-------|---------|
| `domain` | The users' domain. |
| `websocket` | The WebSocket URL, such as `wss://heimdall.example.org/ws`. |
| `protocol` | The protocol version. Apps refuse a server whose version is not theirs. |
| `server` | The server's name and version. |
| `signups` | The sign-up setting: `closed`, `approval` or `open`. |
| `push_key` | The server's VAPID public key, when push is on. |
| `web` | Where the web pages are, or null when they are off. |
| `web_login` | Whether the web pages, and logging in through the browser, are there. |
| `quic` | `port`, `host` (when not the WebSocket's) and `cert_sha256` (when the server made its own certificate), or null when QUIC is off. |
| `oauth` | The OAuth metadata address, or null when the web pages are off. |

The server serves this document itself at `/.well-known/heimdall`. When
the server runs on another host than the domain, the users' domain needs
to pass that one address on to it (below), and `[server] websocket_url`
must say where the WebSocket is.

The apps take where to find QUIC, and its certificate, only from a
document that came over HTTPS (or from a test server on the local
network), so serve it over HTTPS.

## nginx in front

`packaging/nginx.conf` is a complete site for the server on its own host
(`/usr/share/doc/heimdall-server/nginx.conf` in the Arch package). Its
example: users addressed as `kim@example.org`, the server on
`heimdall.example.org`, Heimdall on `127.0.0.1:7373`, and in
`heimdall.toml`:

```toml
[server]
domain = "example.org"
websocket_url = "wss://heimdall.example.org/ws"
```

What the sample does:

- Listens on port 443 with your Let's Encrypt certificate, over TCP and,
  for HTTP/3, over UDP. HTTP/3 is fine for plain requests; WebSockets use
  HTTP/1.1 over TCP.
- Passes `/ws` to Heimdall as a WebSocket, unbuffered, with an hour's read
  and send timeouts (Heimdall pings every 25 seconds, so idle connections
  stay up), and with no access log, which would keep everyone's IP
  address.
- Passes the discovery document, with `Access-Control-Allow-Origin: *`.
- Passes the web pages, and gives the forms that check a password, make
  an account or hand out a token (`/login`, `/signup`,
  `/account/password`, `/oauth/token`) a stricter rate limit.
- Sets `Strict-Transport-Security` on every answer, and drops the copy
  Heimdall sends on its pages (`proxy_hide_header`), so browsers see one.
  Heimdall sets the pages' other security headers itself; do not add them
  again in nginx, or browsers see two policies.
- Sends `X-Real-IP` with the client's address. Heimdall believes that
  header only from the peers in `[server] trusted_proxies` (the sample
  config names 127.0.0.1 and ::1, that is nginx on the same machine), and
  uses it for rate limits and logs. Behind another proxy that sends
  `X-Forwarded-For` or `Forwarded` instead, set `[server] proxy_header`
  to match; with more than one proxy in a row, name each in
  `trusted_proxies`.
- Rate-limits by client address: 10 form posts a minute, 60 other
  requests a minute, 30 new WebSocket connections a minute, and 20
  connections at once.

Use `$host`, not `$http_host`, in `proxy_set_header Host`: `$http_host`
is empty over HTTP/3.

If your TLS settings live in a shared file, keep them there and add only
the certificate lines to this site.

If the web pages have their own address (`[web] bind`), point the page
locations at an upstream for it, as the comment near the top of the
sample shows; `/ws` and `/.well-known/heimdall` stay on the main one. If
the web pages are off, the page locations can go; the server answers them
with "not found" anyway.

### The users' domain

When `example.org` already has a website on the same machine, add this one
location to its server block:

```nginx
location = /.well-known/heimdall {
    proxy_pass http://127.0.0.1:7373;
    proxy_set_header Host $host;
    add_header Access-Control-Allow-Origin "*";
}
```

If `example.org` is hosted on another machine, serve the document there
as a static file instead. Copy what your server answers, from the server
machine:

```sh
curl -H 'Host: heimdall.example.org' http://127.0.0.1:7373/.well-known/heimdall
```

and serve that text at `/.well-known/heimdall` with
`default_type application/json` and `Access-Control-Allow-Origin "*"`. A
static copy must be updated by hand whenever the server's answer changes:
a new protocol version, QUIC settings, or the server's own certificate.
The proxied document never needs touching, so prefer it where you can.

## QUIC and its certificate

QUIC listens on `[quic] bind`, UDP `[::]:7373` by default: every address,
IPv6 and IPv4 (IPv4 alone where IPv6 is turned off). One port serves
every connection. Open it in the firewall, for example:

```sh
sudo ufw allow 7373/udp
```

The same port number on TCP is the server's plain HTTP listener on
`127.0.0.1`, which stays closed to the outside.

The server needs a certificate for QUIC, and has two ways to get one.

### Your Let's Encrypt certificate (recommended)

Set `[quic] cert` and `key`, and the apps check the certificate like any
HTTPS site's. Let's Encrypt keeps private keys readable by root only, and
the server runs as `heimdall`, so `packaging/certbot-deploy-hook.sh`
copies each renewal to `/etc/heimdall/tls`, readable by the server's
group. The server checks the files every ten minutes and loads renewed
ones by itself, with no restart.

Install the hook as root and run it once by hand, with the name certbot
knows your certificate by (`certbot certificates` lists them):

```sh
sudo install -m755 packaging/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/heimdall
sudo HEIMDALL_CERT_NAME=heimdall.example.org /etc/letsencrypt/renewal-hooks/deploy/heimdall
```

The first run keeps the name in `/etc/heimdall/tls/cert-name` and copies
the current files. certbot then runs the hook after every renewal of any
certificate on the host; the kept name says which renewal is Heimdall's,
and the others are left alone. The hook writes under temporary names and
renames, so the server never reads a half-written pair.

Then, in `/etc/heimdall/heimdall.toml`:

```toml
[quic]
cert = "/etc/heimdall/tls/fullchain.pem"
key = "/etc/heimdall/tls/privkey.pem"
```

and restart the server once: `sudo systemctl restart heimdall`.

### The server's own certificate

Set neither `cert` nor `key`, and the server makes its own certificate on
first start and keeps it in the database. It publishes the certificate's
SHA-256 as `quic.cert_sha256` in the discovery document, served over HTTPS
by nginx, and the apps accept exactly that certificate. This works with no
extra setup, but the certificate lives only in the database: restoring a
backup of another database, or starting a new one, gives a new
certificate, and a static copy of the discovery document must then be
updated.

### When QUIC is not used

With `[quic] enabled = false`, or if QUIC cannot start (the port is taken,
the certificate files cannot be read), the discovery document has no
`quic`, the log says why, and the apps use the WebSocket. The apps also
fall back to the WebSocket by themselves when UDP does not get through.

### Limits on new QUIC connections

Every new QUIC connection first gets a Retry, which costs one round trip:
the client has to show it really is at the address it claims before the
server does any work for it. Connections that have not logged in yet are
limited to 16 per address (an IPv6 /64 counts as one) and 256 in all
(`[limits] quic_waiting_per_address` and `quic_waiting`), and must log in
within 15 seconds.

## A test server without TLS

On a test machine you may skip nginx. The apps connect without TLS only
to `localhost`, a name ending in `.localhost` or `.test`, or a private IP
address; for any other host they insist on `wss://`. QUIC still uses the
server's own certificate, which the apps take from the discovery document
the test server serves.
