# TLS and the reverse proxy

The apps reach a Hermod server in two ways, and each gets its TLS
differently:

- **QUIC** over UDP, which the apps try first. A lost piece of audio is
  skipped instead of holding up the rest, and a phone moving from Wi-Fi to
  mobile data keeps its connection. QUIC cannot go through nginx, so the
  server takes it itself, on UDP port 7373 to start with, and does its own
  TLS.
- **The WebSocket** over TCP, when UDP is blocked. It stays behind nginx,
  with the web pages and the discovery document, and nginx does the TLS.

Either way the TLS is version 1.3, and what is said is end-to-end
encrypted inside it. The server itself speaks only plain HTTP on TCP, so
never open `[server] bind` to the network: put nginx in front.

## How the apps find the server

People type only their address, such as `kim@example.org`. The apps fetch
`https://example.org/.well-known/hermod`, the discovery document, which
says where to connect. Its fields:

- `domain`: the people's domain.
- `websocket`: the WebSocket URL, such as `wss://hermod.example.org/ws`.
- `protocol`: the protocol version. The apps refuse a server whose version
  is not theirs.
- `server`: the server program's name and version.
- `name`: the server's name, as its Owners set it in the apps, or null.
- `signups`: who can sign up: `closed`, `approval` or `open`.
- `push_key`: the server's VAPID public key, when push is on, or null.
- `web`: where the web pages are, or null when they are off.
- `web_login`: whether the web pages, and with them logging in through the
  browser, are there.
- `quic`: `port`, `host` (when not the WebSocket's host) and `cert_sha256`
  (when the server made its own certificate), or null when QUIC is off.
- `oauth`: the OAuth metadata address, or null when the web pages are off.
- `federation`: null when federation is off. Otherwise where other
  servers reach this one (`endpoint`), its signing keys (`keys`, each
  with `id`, `key` and `expires`), keys it revoked (`revoked`), `contact`
  and the largest message it takes (`max_frame`).

The server serves this document itself at `/.well-known/hermod`. When
the server runs on another host than the domain, the domain must pass that
one address on to it (see [the people's domain](#the-peoples-domain)), and
`[server] websocket_url` must say where the WebSocket is.

The apps take where to find QUIC, and its certificate, only from a
document that came over HTTPS, or from a test server on the local network.
Serve it over HTTPS.

## nginx in front

`packaging/nginx.conf` is a complete site for the server on its own host.
The Arch package installs it as
`/usr/share/doc/hermod-server/nginx.conf`. Its example has people
addressed as `kim@example.org`, the server on `hermod.example.org`,
Hermod on `127.0.0.1:7373`, and in `hermod.toml`:

```toml
[server]
domain = "example.org"
websocket_url = "wss://hermod.example.org/ws"
```

What the sample site does:

- Listens on port 443 with your Let's Encrypt certificate, over TCP and,
  for HTTP/3, over UDP. HTTP/3 serves plain requests; WebSockets use
  HTTP/1.1 over TCP.
- Passes `/ws` to Hermod as a WebSocket, unbuffered, with read and send
  timeouts of an hour. Hermod pings every 25 seconds, so idle
  connections stay up. If you set your own, keep both at 60 seconds or
  more: nginx ends a WebSocket that is quiet for longer than
  `proxy_read_timeout`, and with less than about two pings' time, one
  ping late on a slow phone network ends the connection, and the app
  says "Connection lost. Reconnecting." It keeps no access log for `/ws`, which would hold
  everyone's IP address.
- Passes the discovery document, with `Access-Control-Allow-Origin: *`.
- Passes the web pages, and gives the addresses that check a password,
  make an account or hand out a token (`/login`, `/signup`,
  `/account/password` and `/oauth/token`) a stricter rate limit.
- Sets `Strict-Transport-Security` on every answer, and drops the copy
  Hermod sends with its pages (`proxy_hide_header`), so browsers see
  one. Hermod sets the pages' other security headers itself. Do not add
  them again in nginx, or browsers see two policies.
- Sends `X-Real-IP` with the client's address. Hermod believes that
  header only from the peers in `[server] trusted_proxies`, and uses it
  for rate limits and logs. The file `config init` writes names
  `127.0.0.1` and `::1`, that is nginx on the same machine. Behind another
  proxy that sends `X-Forwarded-For` or `Forwarded` instead, set
  `[server] proxy_header` to match. With more than one proxy in a row,
  name each in `trusted_proxies`.
- Limits each client address to 10 form posts a minute to those stricter
  addresses, 60 other requests a minute, 30 new WebSocket connections a
  minute, and 20 connections at once. Past them, nginx answers 429.

Use `$host`, not `$http_host`, in `proxy_set_header Host`: `$http_host`
is empty over HTTP/3.

If your TLS settings are in a shared file, keep them there and add only
the certificate lines to this site.

If the web pages have their own address (`[web] bind`), point the page
locations at an upstream for it, as the comment near the top of the sample
shows. `/ws` and `/.well-known/hermod` stay on the main address. If the
web pages are off, the page locations can go; the server answers them
with "not found" anyway.

### The server-to-server address

With [federation](operating.md#federation) on, other servers send
requests to `/s2s/1/` on the host in `[federation] endpoint`. The sample
site passes `/s2s/` to Hermod:

```nginx
location /s2s/ {
    client_max_body_size 2m;
    proxy_pass http://hermod;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    access_log off;
}
```

- A request is at most 1 MiB, so the location raises the sample's 16k
  body limit.
- It has no nginx rate limit. Hermod limits each server by its domain,
  after it has checked the signature; a limit by address in nginx would
  also count against a server that is behaving.
- Do not add or change headers on these requests, and do not rewrite the
  path. Every request is signed over its method, host, path and body.
- Leave the location out when federation is off. The server answers
  `/s2s/` with "not found" anyway.

Conversations that people on two servers share go over a WebSocket
between the servers, at `/s2s/1/ws`. Their voice does not: see
[the voice link between servers](#the-voice-link-between-servers). The
WebSocket needs a
location of its own, before the one above, because a WebSocket needs
the `Upgrade` and `Connection` headers that the other requests must not
have:

```nginx
location = /s2s/1/ws {
    proxy_pass http://hermod;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 120s;
    proxy_send_timeout 120s;
    access_log off;
}
```

- Each server pings the other every 20 seconds, so 120 seconds is
  enough for both timeouts. With nginx's own 60 seconds the link also
  holds.
- Without this location the link's request reaches Hermod without its
  `Upgrade` header and is refused. People then get "SERVER cannot be
  reached" for every conversation on another server, while lookups and
  contact requests still work.
- The upgrade request is signed like every other request. Do not add an
  nginx rate limit here either.

With federation on, the discovery document carries `Cache-Control:
max-age=3600`. Other servers keep it for that long. Do not let nginx or
a CDN keep it longer.

### The people's domain

When `example.org` already has a website on the same machine, add this one
location to its server block:

```nginx
location = /.well-known/hermod {
    proxy_pass http://127.0.0.1:7373;
    proxy_set_header Host $host;
    add_header Access-Control-Allow-Origin "*";
}
```

If `example.org` is on another machine, serve the document there as a
file instead. Copy what your server answers, on the server's machine:

```sh
curl -H 'Host: hermod.example.org' http://127.0.0.1:7373/.well-known/hermod
```

Serve that text at `/.well-known/hermod` with `default_type
application/json` and `Access-Control-Allow-Origin "*"`. A copy must be
updated by hand whenever the server's answer changes: a new protocol
version, the QUIC settings, the server's own certificate, the server's
name or who can sign up. The proxied document never needs this, so use it
where you can.

A server with federation on cannot use a copy. Its document lists its
signing keys, which change, and other servers refuse requests signed
with a key the document does not list. Pass the address on to the server
instead:

```nginx
location = /.well-known/hermod {
    proxy_pass https://hermod.example.org;
    proxy_set_header Host hermod.example.org;
    proxy_ssl_server_name on;
    add_header Access-Control-Allow-Origin "*";
}
```

## QUIC and its certificate

QUIC listens on `[quic] bind`, UDP `[::]:7373` to start with: every
address, IPv6 and IPv4, or IPv4 alone where IPv6 is turned off. One port
serves every connection. Open it in the firewall, for example:

```sh
sudo ufw allow 7373/udp
```

The same port number on TCP is the server's plain HTTP listener on
`127.0.0.1`, which stays closed to the outside.

The server needs a certificate for QUIC, and has two ways to get one.

### Your Let's Encrypt certificate (recommended)

Set `[quic] cert` and `key`, and the apps check the certificate as a
browser does. Let's Encrypt keeps private keys readable by root only, and
the server runs as `hermod`, so `packaging/certbot-deploy-hook.sh`
copies each renewal to `/etc/hermod/tls`, where the server's group can
read it. The server checks the files every ten minutes and loads renewed
ones by itself, with no restart, logging "loaded the renewed QUIC
certificate".

Install the hook as root, and run it once by hand with the name certbot
knows your certificate by (`certbot certificates` lists them):

```sh
sudo install -m755 packaging/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/hermod
sudo HERMOD_CERT_NAME=hermod.example.org /etc/letsencrypt/renewal-hooks/deploy/hermod
```

The first run keeps the name in `/etc/hermod/tls/cert-name` and copies
the current files. certbot then runs the hook after every renewal of any
certificate on the machine; the kept name says which renewal is
Hermod's, and the others are left alone. The hook writes under temporary
names and then renames, so the server never reads a half-written pair.

Then, in `/etc/hermod/hermod.toml`:

```toml
[quic]
cert = "/etc/hermod/tls/fullchain.pem"
key = "/etc/hermod/tls/privkey.pem"
```

and restart the server once: `sudo systemctl restart hermod`.

### The server's own certificate

Set neither `cert` nor `key`, and the server makes its own certificate the
first time it starts, logs "made a new QUIC certificate", and keeps it in
the database. It publishes the certificate's SHA-256 as
`quic.cert_sha256` in the discovery document, which nginx serves over
HTTPS, and the apps accept exactly that certificate. This needs no setup,
but the certificate lives only in the database: restoring another
database's backup, or starting a new one, gives a new certificate, and a
copied discovery document must then be updated.

### The voice link between servers

With [federation](operating.md#federation) on, voice between two servers
goes over QUIC and nothing else. The server that does not host a
conversation opens a QUIC connection to the UDP port of the server that
does, the same port the apps use. It carries the audio of every
conversation the two share, each frame in a packet of its own.

The live link carries the request to talk and the answer. The follower
matches a grant or refusal to the room and the connection that asked,
even when the hub refuses a request at the link's rate limit.
Checking for a contact acceptance in the background leaves the request
to talk alone.

- It does not go through nginx, and needs no nginx location. The ticket
  that opens it is a request under `/s2s/`, which the location above
  already passes.
- Let other servers reach the UDP port in `[quic] bind`, 7373 to start
  with, and let your server send UDP to the ports other servers use.
- It uses the same certificate as the apps' QUIC. With `[quic] cert` and
  `key` set, the other server checks the certificate as for any HTTPS
  site, for the host in `[quic] host`, or else the host in `[federation]
  endpoint`. With the server's own certificate, the other server takes
  exactly the certificate whose SHA-256 the discovery document gives, in
  `federation.quic.cert_sha256`.
- The discovery document's `federation.quic` says where the port is:
  `port`, `host` and `cert_sha256`. It is missing when QUIC is off.
- With `[quic] enabled = false`, or when UDP does not get through
  between two servers, nobody talks across them. Messages, status and
  stored voice messages still cross, over the WebSocket. Someone who
  presses the push-to-talk key is told "Can't talk: the voice link to
  SERVER is not open."
- The log says "opened a voice link to another server" and "another
  server opened its voice link", each with the server's domain, when it
  works. When it does not, it says "could not open a voice link to
  another server" with the reason, or "opening a voice link to another
  server took too long". Your server tries again after 1 second, then 2,
  up to once a minute, for as long as the WebSocket to that server is
  open. Each wait is that long plus a random part of up to as long
  again.

### When QUIC is not used

With `[quic] enabled = false`, or if QUIC cannot start (the port is taken,
or the certificate files cannot be read), the discovery document has no
`quic`, the log says why, and the apps use the WebSocket. The apps also
use the WebSocket by themselves when UDP does not get through. Voice
between servers has no such fallback: see
[the voice link between servers](#the-voice-link-between-servers).

### Limits on new QUIC connections

Every new QUIC connection first gets a Retry, which costs one round trip:
the client has to show that it really is at the address it claims before
the server does any work for it. At most 16 connections that have not
logged in yet are allowed per address (an IPv6 /64 counts as one) and 256
in all, as `[limits] quic_waiting_per_address` and `quic_waiting` set.
Each must log in within 15 seconds.

## A test server without TLS

On a test machine you may leave out nginx. The apps connect without TLS
only to `localhost`, a name ending in `.localhost` or `.test`, or a
private IP address; for any other host they insist on `wss://`. QUIC still
uses the server's own certificate, which the apps take from the discovery
document the test server serves.
