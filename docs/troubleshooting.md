# Troubleshooting

Start with the log and the config check:

```sh
journalctl -u hermod -e
sudo -u hermod hermod-server config check
```

If none of this helps, [report the problem on GitHub](https://github.com/CatsAreCool710/hermod-server/issues).
See [reporting a problem](#reporting-a-problem) for what to include.

## The server will not start

### "refusing to run as root"

The server, and every command that opens the database for writing, refuse
to run as root. Run them as the server's user:
`sudo -u hermod hermod-server ...`. In a container with no other user,
set `HERMOD_ALLOW_ROOT=1`.

### "reading config file ... Create one with: hermod-server --config ... config init --domain YOUR.DOMAIN"

The program did not find its config. A program you built yourself looks
for `hermod.toml` in the current folder unless you give `--config` or
set `HERMOD_CONFIG`; see
[which file is read](configuration.md#which-file-is-read).

### "in config file ...: unknown field", or another config error

Unknown keys and values out of range are errors. The message names the
key; see [Configuration](configuration.md) for what each one takes.

### "updating the database schema (is the server older than the database?)"

A newer `hermod-server` has already updated this database. Install that
version again, or restore the copy made before the upgrade; see
[upgrading](operating.md#upgrading).

### "listening on 127.0.0.1:7373" with "Address already in use"

Something else, perhaps another copy of the server, has the port. Change
`[server] bind`, or stop the other program. With the web pages on their
own address, the message is "listening on ADDRESS for the web pages":
change `[web] bind`.

## The apps cannot find or reach the server

1. Check the discovery document from outside, with the people's domain:

   ```sh
   curl https://example.org/.well-known/hermod
   ```

   It must be JSON with `domain`, `websocket` and `protocol`. If it is
   missing, add the location for it to the domain's site; see
   [the people's domain](tls-and-nginx.md#the-peoples-domain).
2. Check that `websocket` is the right `wss://` address. If the server
   runs on another host than the domain, set `[server] websocket_url`.
3. If the apps say the server speaks another protocol version, update the
   apps or the server so that both match. A copied discovery document may
   be out of date: copy it again, or proxy it instead.
4. Check that nginx passes `/ws` as a WebSocket, with the `Upgrade` and
   `Connection` headers as in the [sample site](tls-and-nginx.md#nginx-in-front).

## Connections use the WebSocket, not QUIC

The apps say in their log whether they connected over QUIC or the
WebSocket. If it is always the WebSocket:

- Check that UDP port 7373, or the port in `[quic] bind`, is open in the
  firewall and in any cloud provider's firewall rules.
- Look for "QUIC is off, clients will use the WebSocket" in the server's
  log, with the reason.
- With `[quic] cert` and `key` set, check that the `hermod` user can
  read both files, and that the certificate is for the host the apps reach
  QUIC at: the WebSocket's host, or `[quic] host`. When a renewal cannot
  be read, the log says "reloading the QUIC certificate" with the error.
- If the certbot hook says "No certificate name in
  /etc/hermod/tls/cert-name", run it once by hand with
  `HERMOD_CERT_NAME`; see
  [your Let's Encrypt certificate](tls-and-nginx.md#your-lets-encrypt-certificate-recommended).

The WebSocket works without QUIC, so the apps still connect; only lost
audio is handled less well.

## Apps keep saying "Connection lost. Reconnecting."

Now and then is normal: a phone changing networks, or the server
restarting. If it happens every few minutes:

- Over the WebSocket, check `proxy_read_timeout` and
  `proxy_send_timeout` in nginx's `/ws` location. They must be 60 seconds
  or more (see [nginx in front](tls-and-nginx.md#nginx-in-front)): the
  server pings every 25 seconds, and a shorter timeout ends quiet
  connections.
- Over QUIC, UDP port 7373, or the port in `[quic] bind`, must be open,
  in the firewall and in any cloud provider's rules; QUIC does not go
  through nginx. The server sends a QUIC keep-alive every 25 seconds and
  ends a connection silent for 90. Apps from before this release asked
  for 20 seconds, so a phone that slept with its screen off lost its
  connection each time: update the apps.
- On phones, battery settings that stop the app look the same. See the
  app's own troubleshooting.

## Logging in

### Nobody can log in with a password after a restore

The database is not the one the accounts' passwords were set with, and
its OPAQUE key differs. Compare the fingerprint `config check` shows with
the one from before. Restore the right database, or set every password
again with `user passwd`.

### Wrong passwords, and then no more tries

After 10 wrong passwords for one name from one address within 15
minutes, that name cannot log in with a password from there until the 15
minutes are over. Wait, and check the name. See
[limits](operating.md#limits).

### Someone lost their authenticator app and backup codes

Run `hermod-server user second-factor-off NAME`; see
[two-step verification](accounts.md#two-step-verification).

### Every login seems to come from 127.0.0.1

nginx is not sending `X-Real-IP`, or the server does not believe it, so
rate limits count every client as nginx. The log says once "a proxy on
this machine sends x-real-ip, but server.trusted_proxies does not name
it". Add `proxy_set_header X-Real-IP $remote_addr;` as in the sample site,
and `trusted_proxies = ["127.0.0.1", "::1"]` under `[server]` in
`hermod.toml`. A proxy that sends `X-Forwarded-For` or `Forwarded` needs
`proxy_header` set to that header too.

## Web pages

### The pages answer "not found"

The pages are off (`[web] enabled = false`), the server was built without
them, or they are on their own address (`[web] bind`) and nginx still
points at the main one. `config check` says which.

### Logging in on the web page does nothing, or the login does not stay

The pages need HTTPS: their cookie is `Secure`. Use them through nginx,
not at `http://127.0.0.1:7373`. A web login also ends after 12 hours.

### Passkeys cannot be added

Passkeys need the web pages on a host name, not an IP address.

### A page says it needs JavaScript

The **Log in**, **Sign up** and **Password and passkeys** pages check
passwords in the browser. Without JavaScript, use **Log in with the app**,
at `/login/app`, or the apps.

### The sign-up mode cannot be changed on the admin page

Only Owners can change who can sign up. Make the account an Owner with
`hermod-server user make-owner NAME`, or use `hermod-server signups`.

## Changes from the command line do not take effect at once

A running server checks its connections every 30 seconds, picks up a new
announcement or message of the day within a minute, and a scheduled
restart within 15 seconds. A server role given or taken reaches the
person's open apps within 30 seconds. `hermod-server federation`
commands and the block file take effect within 5 seconds.

## Another server refuses yours

`hermod-server federation ping DOMAIN` says why. So does the other
server's log, and yours when it is your server that refuses.

- "the server is not running: nothing answers on ADDRESS": start your
  server. The other server checks requests against your discovery
  document.
- "the running server has federation off; restart it to turn it on": the
  config file says `enabled = true`, but the server was started before.
- "this server does not talk to DOMAIN": your own lists block it, or
  your mode is `"allowlist"` and it is not allowed. See
  [which servers yours talks to](operating.md#which-servers-yours-talks-to).
- "DOMAIN could not be reached: its discovery document could not be
  fetched", with the cause: check the domain, its DNS and its
  certificate.
- "DOMAIN could not be reached: it does not federate": federation is off
  there.
- "DOMAIN could not be reached: its discovery document is for another
  domain": `https://DOMAIN/.well-known/hermod` answers with another
  server's document.
- "DOMAIN refused: this server does not talk to yours": it blocks your
  server, or only talks to servers on its allow list.
- "DOMAIN refused: could not fetch your discovery document": it cannot
  reach `https://YOUR.DOMAIN/.well-known/hermod`. Check that the
  address is served over HTTPS with a certificate for your domain, and
  that its `domain` is yours.
- "DOMAIN refused: unknown key": your discovery document, as that server
  sees it, does not list the key your server signs with. A static copy of
  the document is the usual cause; see
  [the people's domain](tls-and-nginx.md#the-peoples-domain).
- "DOMAIN refused: bad signature": something between the two servers
  changes the request. Check that nginx passes `/s2s/` on unchanged.
- "DOMAIN refused: signed for another host": that server's
  `[federation] endpoint` does not match the host it is reached at.
- "DOMAIN refused: too old" or "from the future": one of the two clocks
  is wrong by more than five minutes, or one minute ahead. Set the clock
  with NTP.
- "DOMAIN refused: content-digest does not match the body": something
  between the two servers changes the request's body.
- "DOMAIN refused: status 404": `/s2s/` is not passed on to that server.
  See [the server-to-server address](tls-and-nginx.md#the-server-to-server-address).
- "DOMAIN is taking no more requests from this server for N seconds":
  your server is over that server's limit.

## Someone cannot add a person on another server

The app says why.

- "You can't add NAME@DOMAIN: your server does not talk to DOMAIN.":
  federation is off on your server, or your lists block that server, or
  your mode is `"allowlist"` and it is not allowed. See
  [which servers yours talks to](operating.md#which-servers-yours-talks-to).
- "You can't add NAME@DOMAIN: DOMAIN does not talk to your server.":
  federation is off there, or that server blocks yours or does not allow
  it.
- "You can't add NAME@DOMAIN: DOMAIN could not be reached. Try again
  later.": run `hermod-server federation ping DOMAIN`, which says why;
  see [another server refuses yours](#another-server-refuses-yours). The
  same message shows when your server is over that server's limit for
  lookups.
- "There is no account called NAME@DOMAIN.": that server answered, and
  has no such account, or the account is disabled.

A contact request that the other person never sees, with no message on
either side, can mean they blocked the sender or the sender's server.
Nobody is told about a block.

## A conversation on another server cannot be reached

The app names the server and says why.

- The app says the server cannot be reached, while adding people there
  still works: the WebSocket between the servers does not get through.
  Check that nginx on both servers has the `/s2s/1/ws` location with
  the `Upgrade` and `Connection` headers. See
  [the server-to-server address](tls-and-nginx.md#the-server-to-server-address).
  The log of the server that hosts the conversation shows "another
  server opened its link" when the link works.
- The app says your server does not talk to that server, or that server
  does not talk to yours: see
  [which servers yours talks to](operating.md#which-servers-yours-talks-to).
- The app says some messages may be missing: the hosting server could
  not reach yours for more than 24 hours, or held more for it than its
  `queue_megabytes`, or more for all servers than its
  `queue_total_megabytes`. Messages from that time are on the devices that
  were connected then, and not on your server.
- Messages arrive late after your server was down: the hosting server
  tries again at most every 5 minutes. Your server asks for what waits
  when it starts.
- `hermod-server federation list` shows how many items wait for each
  server.

## Nobody can talk in a conversation on another server

The app says "Can't talk: the voice link to SERVER is not open.", or
people on one server hear nothing live from the other while messages
still arrive. Voice between two servers goes over QUIC only. See
[the voice link between servers](tls-and-nginx.md#the-voice-link-between-servers).

- Check `[quic] enabled` on both servers. A server with QUIC off has no
  `quic` in the `federation` object of its discovery document.
- Check that UDP port 7373, or the port in `[quic] bind`, of the server
  that hosts the conversation is open to the other server, in the
  firewall and in any cloud provider's firewall rules. Check that the
  other server may send UDP out.
- Look in the log of the server that does not host the conversation for
  "could not open a voice link to another server", with the reason. "it
  takes no QUIC" means the hosting server's QUIC is off. "opening a voice
  link to another server took too long" means UDP does not get through.
- With `[quic] cert` and `key` set on the hosting server, check that the
  certificate is for the host in `[quic] host`, or else for the host in
  `[federation] endpoint`.
- After the hosting server got a new certificate of its own, from a
  restored or new database, the other server keeps the old discovery
  document for up to an hour. The voice link opens once it has fetched
  the new one.

## Old history, logins or invites are not deleted

Nothing is deleted by age while the clock reads earlier than 2026, and for
a day after the clock jumps by more than an hour, while the server runs or
across a restart. The server keeps the last time it trusted its clock in
the database. The log then says "the clock jumped", "the clock is far from
when this server last ran" or "the clock reads before this server was
made". A server stopped for more than a day waits a day too. Deleting by
count goes on meanwhile. Set the clock right, and the server catches up by
itself.

## Memory or many connections

If the journal says the service was killed for memory, systemd restarts
it by itself. For a server that has outgrown the defaults, raise
`MemoryMax` with `systemctl edit hermod`, and keep `total_send_queue_mb`
in [`[limits]`](configuration.md#limits) well under it. See
[what a server needs](operating.md#what-a-server-needs).

## The server stopped, or keeps restarting

Look in the journal, `journalctl -u hermod -e`, for a line starting
`panic:`. It gives the message, the place in the code and a backtrace.
With `[logging] directory` set, the same is in the newest
`crash-DATE-TIME.txt` there. It holds no account, address or message, so
it can go in a bug report as it is. See [crashes](operating.md#crashes).

A line saying the watchdog timed out means the server hung for 30 seconds
and systemd restarted it. Connected apps reconnect by themselves either
way.

## An update went wrong

The server copies the database before a new version changes its layout;
see [the copy made before a database update](operating.md#the-copy-made-before-a-database-update)
for where the copy is and how to go back to it.
`hermod-server server status` shows the migrations still waiting.

## Reporting a problem

[Report it on GitHub](https://github.com/CatsAreCool710/hermod-server/issues),
with:

- What `hermod-server --version` says.
- What you did, what you expected, and what happened instead, with the
  lines from the log around it. Look over log lines before you share
  them: at `info` they name no account, but they may hold IP addresses,
  and at `debug` they name accounts.
- Any crash file, as it is.
- Which apps and versions the people affected use, if it is about them.

## Starting a channel together

If the member who restarted a private channel goes offline, a
verified device in the new group can answer. A returning device
checks both replies and the intervening changes before it can
join. A membership change during delivery can invalidate an
answer. Missing or expired evidence keeps the channel paused.
The server cannot replace a missing member's verification.

An Owner or an existing member with a verified place starts the group.
A visitor to a public channel waits for that step and then self-joins.
This gives members a signed admission to check before any handover.

When two devices start encryption at once, the host records which
attempt won and the result of the other submission. The second
device checks its own receipt, discards its tentative start and
joins the accepted group. Reconnecting retrieves the same decision within
the replay window.
