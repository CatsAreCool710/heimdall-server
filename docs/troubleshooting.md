# Troubleshooting

Start with the log and the config check:

```sh
journalctl -u heimdall -e
sudo -u heimdall heimdall-server config check
```

## The server will not start

### "refusing to run as root"

The server and every command that opens the database refuse to run as
root. Run them as the server's user: `sudo -u heimdall heimdall-server
...`. In a container with no other user, set `HEIMDALL_ALLOW_ROOT=1`.

### "reading config file ... Create one with: heimdall-server --config ... config init --domain YOUR.DOMAIN"

The program did not find its config. A program you built yourself
looks for `heimdall.toml` in the current folder unless you give
`--config` or set `HEIMDALL_CONFIG`; see
[which file is read](configuration.md#which-file-is-read).

### "in config file ...: unknown field" or another config error

Unknown keys and bad values are errors. The message names the key; see
[configuration](configuration.md) for what each takes.

### "updating the database schema (is the server older than the database?)"

A newer `heimdall-server` has already updated this database. Install
that version again, or restore the backup made before the upgrade; see
[upgrading](operating.md#upgrading).

### "listening on 127.0.0.1:7373" with "Address already in use"

Something else, perhaps another copy of the server, has the port.
Change `[server] bind`, or stop the other program.

## The apps cannot find or reach the server

1. Check the discovery document from outside, with the users' domain:

   ```sh
   curl https://example.org/.well-known/heimdall
   ```

   It must be JSON with `domain`, `websocket` and `protocol`. If it is
   missing, add the location for it to the users' domain; see
   [the users' domain](tls-and-nginx.md#the-users-domain).
2. Check that `websocket` is the right `wss://` address. If the server
   runs on another host than the domain, set `[server] websocket_url`.
3. If the apps say the server speaks another protocol version, update the
   apps or the server so both match. A static copy of the discovery
   document may be out of date: copy it again, or proxy it instead.
4. Check that nginx passes `/ws` as a WebSocket (the `Upgrade` and
   `Connection` headers in the [sample site](tls-and-nginx.md#nginx-in-front)).

## Connections fall back to the WebSocket

The apps say in their log whether they connected over QUIC or the
WebSocket. If it is always the WebSocket:

- Check that UDP port 7373 (or `[quic] bind`) is open in the firewall and
  any cloud security group.
- Look for "QUIC is off, clients will use the WebSocket" in the server's
  log, with the reason.
- With `[quic] cert` and `key`, check the `heimdall` user can read both
  files, and that the certificate is for the host the apps reach QUIC at
  (the WebSocket's host, or `[quic] host`). The log says "reloading the
  QUIC certificate" with the error when a renewal cannot be read.
- If the certbot hook says there is no certificate name, run it once by
  hand with `HEIMDALL_CERT_NAME`; see
  [your Let's Encrypt certificate](tls-and-nginx.md#your-lets-encrypt-certificate-recommended).

The WebSocket works without QUIC, so the apps still connect; only lost
audio is handled less well.

## Logging in

### Nobody can log in with a password after a restore

The database is not the one the accounts' passwords were set with, and
its OPAQUE key differs. Compare the fingerprint `config check` shows
with the one before. Restore the right database, or set every password
again with `user passwd`.

### An older account cannot log in with its password

Accounts made before OPAQUE logins need `heimdall-server user passwd
NAME` once.

### "wrong username or password", and then no tries left

After 10 wrong passwords for one name from one address within 15
minutes, that name cannot log in with a password from there for the
rest of the 15 minutes. Wait, and check the name. See
[limits](operating.md#limits).

### Someone lost their authenticator app and backup codes

`heimdall-server user second-factor-off NAME`; see
[two-step verification](accounts.md#two-step-verification-and-resetting-it).

### Every login seems to come from 127.0.0.1

nginx is not sending `X-Real-IP`, or the server does not believe it, so
rate limits count every client as nginx. Add
`proxy_set_header X-Real-IP $remote_addr;` as in the sample site, and
`trusted_proxies = ["127.0.0.1", "::1"]` under `[server]` in
`heimdall.toml`. A proxy that sends `X-Forwarded-For` or `Forwarded`
needs `proxy_header` set to that header too.

## Web pages

### The pages answer "not found"

The pages are off (`[web] enabled = false`), the server was built
without them, or they are on their own address (`[web] bind`) and nginx
still points at the main one. `config check` says which.

### Logging in on the web page does nothing, or the session does not stick

The pages need HTTPS: their cookie is `Secure`. Use them through nginx,
not on `http://127.0.0.1:7373`.

### Passkeys cannot be added

Passkeys need the web pages on a host name, not an IP address.

### A page says it needs JavaScript

The log-in, sign-up and password pages check passwords in the browser.
Without JavaScript, use "log in with the app" at `/login/app`, or the
apps.

## Changes from the command line do not take effect

A running server checks its connections every 30 seconds and picks up a
new announcement or message of the day within a minute. A staff role
given or removed reaches the person's open apps within 30 seconds.

## Old history, logins or invites are not deleted

Nothing is deleted by age while the clock reads before 2026, and for a
day after it jumps by more than an hour, while the server runs or
across a restart (the server keeps the last time it trusted its clock in
the database): the journal says "the clock jumped" or "the clock is far
from when this server last ran". A server stopped for more than a day
waits a day too. Deleting by count goes on meanwhile. Set the clock
right; it catches up by itself.

## Memory or many connections

If the journal says the service was killed for memory, it restarts by
itself. For a server that has outgrown the defaults, see
[large servers](operating.md#large-servers).

## The server stopped or keeps restarting

Look at the journal, `journalctl -u heimdall -e`, for a line starting
`panic:`. It gives the message, the place in the code and a backtrace.
With `[logging] directory` set, the same is in the newest
`crash-DATE-TIME.txt` there; it holds no account, address or message, so
it can go in a bug report as it is. See [crashes](operating.md#crashes).

A line saying the watchdog timed out means the server hung for 30 seconds
and systemd restarted it. Connected apps reconnect by themselves either
way.

## An update went wrong

The server copies the database before a new version changes its layout:
see [the copy made before a database update](operating.md#the-copy-made-before-a-database-update)
for where the copy is and how to go back to it.
`heimdall-server server status` shows the migrations still waiting.
