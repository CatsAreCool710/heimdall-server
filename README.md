# Heimdall server

The server for Heimdall, a privacy-first push-to-talk app: channels and
contacts, live voice with talk tones, end-to-end encrypted, on a server you
host yourself that cannot hear what is said.

## Very experimental

Heimdall is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and its
protocol, database and saved files still change in ways that break what
came before: an update can mean setting passwords again, linking devices
again and losing local history. Don't rely on it yet to keep anything
private or to reach anyone when it matters. It's written with AI help; see
[How Heimdall is made](#how-heimdall-is-made).

## Layout

- `crates/heimdall-server`: the server itself, as a library: the relay,
  accounts, the database and the discovery document. Built for Linux; also
  runs on Windows.
- `crates/heimdall-web`: the web pages and OAuth for apps (see Web pages).
  It uses the server library through the small `web_api` module there.
- `crates/heimdall-opaque-wasm`: the OPAQUE password client compiled to
  WebAssembly for the web pages; its built files are committed in
  `crates/heimdall-web/assets` (see Building).
- `crates/heimdall-server-bin`: the `heimdall-server` program, with the
  web pages unless built without them.
- `protocol/`: the wire protocol and encryption shared with the clients, a
  git submodule (the heimdall-protocol repository). How the encryption
  works is in `protocol/docs/encryption.md`, what the server can and cannot
  see in `protocol/docs/privacy.md`.
- `packaging/`: the Arch package (`arch/PKGBUILD`), the systemd unit, user
  and directories (`systemd/`), and a sample nginx site.
- `scripts/install.sh`: builds and installs the server as a service on any
  systemd Linux.

Clone with the submodule:

```
git clone --recursive <url>
```

or, in a clone made without it, `git submodule update --init`.

## Building

Needs Rust (1.91 or newer, from your distribution or rustup) and a C
compiler. On Arch: `pacman -S rust git base-devel`; on Debian or Ubuntu:
`apt install cargo git build-essential pkg-config`.

```
cargo build --release -p heimdall-server-bin
```

The program is `target/release/heimdall-server`. For a server with no web
pages at all, not even in the program, add `--no-default-features` (see
Web pages).

The web pages' password script is built separately, because it is
WebAssembly: `scripts/build-wasm.sh`. It adds the `wasm32-unknown-unknown`
target with rustup, installs `wasm-bindgen-cli` at the version
`crates/heimdall-opaque-wasm` pins (0.2.130) into the build folder if it is
missing, and writes `opaque.js` and `opaque_bg.wasm` to
`crates/heimdall-web/assets`. The built files are committed, so building
the server does not need any of it; run the script again after changing
`heimdall-opaque` or `heimdall-opaque-wasm`, and commit what it writes.

Passwords are checked with OPAQUE, so the server never sees them (see
`protocol/docs/login.md`). Accounts made before that have no OPAQUE record
and cannot log in with a password until an admin sets one again with
`heimdall-server user passwd NAME`; logins saved on devices keep working.

## Installing

The server runs as its own system user, `heimdall`, which owns only the
database (`/var/lib/heimdall`) and log folder; the config in
`/etc/heimdall` belongs to root and is readable by the server. The server
and every command that opens the database refuse to run as root, so run
the account commands as that user: `sudo -u heimdall heimdall-server ...`.
(`HEIMDALL_ALLOW_ROOT=1` overrides this, for containers.)

- **Arch Linux:** `cd packaging/arch && makepkg -si`. It runs the tests,
  creates the user, and installs a starting config to edit.
- **Other systemd Linux:** `scripts/install.sh ptt.example.org` builds it,
  creates the user and directories, writes the config and installs the
  service.
- **By hand:** the steps are at the top of
  `packaging/systemd/heimdall.service`.

Then add yourself as an admin and start it:

```
sudo -u heimdall heimdall-server user add yourname --admin
sudo systemctl enable --now heimdall
```

The service is locked down: check it with `systemd-analyze security heimdall`.
Its memory is capped at 1 GiB; if it is ever stopped for that, or crashes,
systemd starts it again, waiting a little longer each time (up to a
minute), and never gives up.

### Connections: QUIC first, the WebSocket behind nginx

The apps connect over **QUIC** (UDP) when they can, and over the
**WebSocket** when UDP is blocked. Over QUIC a lost bit of audio is skipped
instead of holding up the rest, and a phone moving from Wi-Fi to mobile
data keeps its connection.

- **The WebSocket and the web pages** stay behind nginx, with your Let's
  Encrypt certificate (`packaging/nginx.conf`).
- **QUIC** cannot go through nginx, so the server takes it itself, on UDP
  port 7373 by default (`[quic]` in the config). Open that UDP port in
  the firewall. One port serves every connection.
- **Its certificate:** point `[quic] cert` and `key` at your Let's Encrypt
  files and the apps check it like any HTTPS site. The keys are readable
  by root only, so `packaging/certbot-deploy-hook.sh` copies each renewal
  to `/etc/heimdall/tls`, readable by the server, which loads the new files
  by itself within ten minutes. Run the hook once by hand with
  `HEIMDALL_CERT_NAME` set to the certificate's name: it keeps the name in
  `/etc/heimdall/tls/cert-name`, so later renewals of other certificates
  on the host are left alone. Set nothing, and the server makes its own
  certificate and publishes its fingerprint in the discovery document
  (served over HTTPS by nginx); the apps then accept exactly that one.

Either way the TLS is 1.3 with post-quantum key exchange (aws-lc-rs), and
what is said is end-to-end encrypted inside it.

Every new QUIC connection first gets a Retry, which costs one round trip
when connecting: the client has to show it really is at the address it
claims before the server does any work for it. Connections that have not
logged in yet are limited to 16 per address (an IPv6 /64 counts as one)
and 256 in all, and must log in within 15 seconds.

## Trying it out

Without installing, from a folder of your choice:

```
heimdall-server config init --domain ptt.example.org
heimdall-server user add yourname --admin
heimdall-server
```

`config init` writes a commented `heimdall.toml`. Every command takes
`--config PATH` (or the `HEIMDALL_CONFIG` environment variable); packaged
builds look in `/etc/heimdall/heimdall.toml` when neither is given (set
`HEIMDALL_DEFAULT_CONFIG` at build time to choose). Run
`heimdall-server config check` after editing it: unknown keys and bad
values are errors, not silently ignored.

The server speaks plain HTTP on `127.0.0.1:7373`: the WebSocket at `/ws`,
the discovery document, and the web pages (unless they have their own
address or are off: see Web pages). Put nginx in front for TLS:
`packaging/nginx.conf` shows the server on its own host plus the one
location the users' domain needs for discovery. QUIC listens on UDP 7373
of every address, IPv6 and IPv4 (`[::]:7373`), by default, directly (see
above); where IPv6 is turned off it falls back to IPv4 alone.

## Accounts, sign-ups and admins

Admins choose who may get an account, from the admin web page, the app's
Admin menu, or the command line:

- **Closed** (the default): only admins make accounts, with `user add`.
- **By approval**: anyone may ask, on the sign-up page or from the apps,
  with a note to the admins. Online admins hear about each request at
  once; the account works once an admin approves it.
- **Open**: anyone may sign up.

Signing up works from the apps too, over the same connection they log in
on, with the same rules as the web page (name checks, the sign-up limit
per address; the apps check the password's length, as the server never
sees it), so a server can run with its web pages off. People change their
password from the apps (their other devices are logged out; the one they
are on stays), list the devices that stay logged in as them and log out any
of them, turn an authenticator app on or off, make new backup codes,
remove passkeys, and let a browser in by its code.

**Server invitations** let someone sign up even when sign-ups are closed
or need approval: the account works at once. An admin makes one from the
apps (`server invite create` in the terminal clients, Invite someone to
this server in the desktop app) or with `heimdall-server invite create`;
it shows a code and a `heimdall://invite?...` link, once, to pass on. The
server keeps only a hash of the code, with how many people it still lets
in and when it ends. Admins choose how many people and days (up to 1000
and 365); members may make invitations for one person only if the config
allows it:

```toml
[invites]
members = false   # whether members, not only admins, may invite
days = 7          # how long members' invitations last, and admins' by default
per_member = 5    # how many a member may have waiting at once
```

Admins manage accounts and nothing else, by design: approving and turning
away sign-ups, disabling and enabling accounts (which logs them out
everywhere at once). Nothing lets an admin, or anyone, see someone else's
contacts or channels, join their conversations, or listen in, because the
server does not have that to show: see Privacy below.

## Web pages

Plain HTML forms, so they work with any browser and screen reader. Only
the three pages that take a password run a script (this site's own OPAQUE
code, see below); every other page has none:

- `/signup` and `/login` (script). Logging in also works with a passkey
  alone, or, without JavaScript, from `/login/app`: the page shows a code,
  and an app logged in as you approves it.
- `/account`: make a one-time login link for the app (also shown as a QR
  code), see and log out the devices that stay logged in, turn an
  authenticator app on or off (its secret as text and a QR code), make new
  backup codes, remove passkeys, log out.
- `/account/password` (script): change your password (which logs out
  everything else) and add a passkey.
- `/device`: approve an app that shows a code (see Apps).
- `/admin`: the sign-up setting, waiting requests, accounts.

They are on by default. The `[web]` section of the config changes that:

```
[web]
enabled = true
# bind = "127.0.0.1:7374"
```

- `enabled = false` turns them off, OAuth for apps included: their
  addresses are not found. Accounts are then made from the apps or with
  `heimdall-server user add`, and apps cannot log in through the browser.
- `bind` serves them, and the OAuth endpoints, on an address of their own
  instead of beside the WebSocket. `/ws` and `/.well-known/heimdall` stay
  on `server.bind`, which then answers "not found" for the web pages;
  point nginx's other locations at the new address.

The discovery document says which: `web_login` is `true` when the pages
are served, and `false` when they are not, with `web` and `oauth` left
empty (null), so apps can leave out logging in through the browser. With
the pages on their own address, `web` still names the WebSocket's host
over HTTPS: nginx in front serves both there.

A server built with `--no-default-features` has no web code at all and
ignores `[web]`, saying so in its log if the config turns the pages on.

Security: random 256-bit session tokens stored only as hashes, in a
`__Host-` cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`; a CSRF
token on every form plus a same-site check on every POST; a strict
Content-Security-Policy with no scripts, no framing and no referrer (login
links carry a token), except that the three password pages allow
`script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, for
scripts checked by Subresource Integrity; log-in and sign-up attempts rate
limited per address; passwords checked with OPAQUE in the browser, never
sent. Login links work once, for ten minutes. Passkeys use the host name of
the web pages' address: they need a name, not an IP address.

## Apps: OAuth and the API

Other apps log in for people the way Mastodon apps do, with OAuth 2, so
they never see a password:

1. The app registers: `POST /api/v1/apps` with `client_name`,
   `redirect_uris` and `scopes` (JSON or a form, Mastodon's field names).
   It gets a `client_id` and `client_secret`; with
   `"token_endpoint_auth_method": "none"` it is a public app with no
   secret.
2. It sends the person to `/oauth/authorize` (authorization code, PKCE with
   S256 required). They log in if needed and see what the app asks for,
   then Allow or Deny.
3. It trades the code at `/oauth/token` for a token, and can give the token
   back at `/oauth/revoke`.

`/.well-known/oauth-authorization-server` lists the endpoints, and the
discovery document points to it. Redirect URIs may be HTTPS, loopback
(`http://127.0.0.1`, which the app may come back to on any port, RFC 8252)
or an app's own scheme (`org.example.app:/callback`). The out-of-band
`urn:ietf:wg:oauth:2.0:oob` is gone: apps with no browser at hand use the
device authorization grant (RFC 8628) instead. They ask `/oauth/device`
for a code, show it with the address `/device`, and ask `/oauth/token`
with `grant_type=urn:ietf:params:oauth:grant-type:device_code` every 5
seconds until the person approves or denies it there; codes last 15
minutes. An app that only does this registers with no redirect URIs.

Scopes:

- `read`: `GET /api/v1/accounts/verify_credentials` (the account's name,
  address, and whether it is an admin).
- `talk`: log in to the WebSocket with the token (`TokenLogin`) and use
  rooms, Echo and push. Unlike the Heimdall apps, such an app cannot change
  the account: its keys, devices, vault, recovery copy and inbox, and
  linking devices, stay with apps the person logged in to themselves.
- `admin`: server administration over the WebSocket, for admins. Without
  it, an admin's app sees a plain account.

Tokens last a year from last use, like device tokens, and show on the
account page under the app's name, where they can be logged out. None of
this reaches what is said: an app with a token is not one of the person's
devices, cannot be linked as one, and so cannot decrypt anything.

## Privacy

The server is built so that what it would be most tempting to snoop on is
not there to snoop on. In short (`protocol/docs/privacy.md` has the details):

- **Who talks to whom.** Like a Matrix or Mastodon server, the server
  knows who is connected and which conversations they are in, and so who
  talks with whom and when. It keeps that in memory only, never stores or
  logs it, and uses it to pass conversations on and keep banned people out
  of channels.
- **Your lists.** Contacts, channels and status are kept in a vault sealed
  with your account's key, so only your devices can read it; the server
  stores its size. Contact invitations go to an inbox, sealed to the
  person invited.
- **What is said.** All audio is end-to-end encrypted (below), and so is
  a channel's welcome message.
- **Invite-only channels.** The server keeps their admins, rules and
  bans, but not their names: it lists them nowhere, and its admins see
  only how many there are.
- **Moved channels.** A channel that moves leaves a note in its old room
  saying where it went, sealed for its members; the server keeps it for
  90 days without being able to read it, and knows only that the old room
  and the new one are the same channel.
- **Logs** hold logins, admin actions and failures, never rooms or who is in
  them.

## Several devices

An account can be on several devices at once, such as a computer and a
phone. The first device makes the account's keys. Each new device shows an
8-digit code on its first login; type it on a device you already have
(File, Link a device) and the keys go across, encrypted so the server cannot
read them. Your lists and status follow you across devices, and audio
reaches all of them. A new account also gets a recovery key, twelve words
that restore it on a new device without another one; the server keeps the
account's keys sealed with them and cannot open that copy. A lost or stolen
device is shut out by changing the account's keys from another device,
which logs out every other device. With no device and no recovery key,
"Start over with new keys": contacts are told the keys changed, and the
lists start empty.

## Channel moderation

A channel's creator is its admin and can make others admins. Admins set the
longest turn, take the floor from whoever is talking, kick, ban, and choose
which servers' accounts may join. It is all signed by the channel's admins,
each with their own account's identity key; who the admins are is a signed
list too, started by the channel's creator and changed only by an admin.
The server enforces
turn length, taking the floor and kicks by checking signatures, and bans and
server rules by keeping those accounts out of the channel; members
also take banned people out of the encrypted group. See
`protocol/docs/encryption.md`.

Channels in the directory are found by name, so anyone on the server can
join one. An invite-only channel's room comes from a random key instead,
handed only to those invited: the server keeps its admins, signed rules
and bans like any channel's, and keeps banned accounts out, but never
learns its name and lists it nowhere. Its signed rules must say whether
it is invite-only.

An invite-only channel's key gets passed around, so someone banned may
still hold it and come back from another account. Its admins shut them
out by moving the channel to a room with a new key, sealed for the members
of the group as it is now (the banned person was already taken out of
it). Moving also makes a channel in the directory invite-only, or an
invite-only one public under a free name, in the room that name gives.
The server checks the move is signed by one of the channel's admins, for
the group's current epoch, with rules for the new room; the channel takes
its admins, rules and bans there. The old room only says
where the channel went: anyone opening it hears that after joining, and
can still fetch the group's commits to read it, but nothing else happens
there. It is kept for 90 days. A name given up by making the channel
invite-only cannot be taken by another channel until then, so members who
were away find where it went; the channel itself may come back to it. A
name given up by renaming the channel is free at once: otherwise renames
could hold any number of names. Moves to or from a public name are limited
to 5 per channel in 30 days; moves between invite-only rooms, as for
banning, are not limited. Going public takes the name's room back from an
invite-only channel or a group someone started there first. The channel's
stored history does not move: the old room's is deleted, and so is its
welcome message, which members seal again in the new room.

A channel's welcome message (what it is for, its rules) is sealed with the
channel's keys, so the server keeps it but cannot read it; the signed rules
carry its hash, so members know an admin wrote it and the server cannot
hand back another. The server keeps none unless the rules pin one. Members
seal it again as the group moves on; since the server cannot tell a right
copy from a wrong one, it keeps up to 3 for each epoch, one per account,
and devices use the one that matches. Only an admin can change it, which
replaces every copy. Whoever opens the room gets the copies right after
joining.

## End-to-end encryption

Everything said is encrypted on the talker's device and decrypted only on
the listeners' devices. The server, and anyone who can read its database or
traffic, cannot listen in. That includes the admin, by design.

Each conversation (a channel, or two contacts) is an MLS group (RFC 9420)
with every app install in it as a member, and each 20 ms audio frame is
sealed with SFrame (RFC 9605) using keys from that group. The server keeps
the groups in order but holds no key that opens them. Each account has an
identity key, and each of its devices carries a certificate signed by it,
so devices take out of a group anyone the account did not sign for: a
hostile server cannot slip in a device of its own. The Echo test contact
uses a key that never leaves your device.

Verifying contacts is optional. Adding someone trusts the keys they have
then. To be sure, compare safety words with them (two rows of twelve,
one for each of you), in person or by
phone (Conversations, Verify contact), and mark them verified. If a
contact's keys change later, perhaps because they started over, you get a
gentle notice; if you had verified them, a warning instead, and their audio
is held until you accept the new keys.

Each computer keeps its keys in a small database in the app's data folder
(`%APPDATA%\Heimdall\keys` on Windows, `~/.local/share/heimdall/keys` on
Linux). Logging out for good deletes them.

## Stored history

The server keeps conversations' messages and recorded talk turns, sealed,
for members who were away, and announcements and the message of the day
from its admins. It cannot open what it keeps and does not store who
sent it. The `[history]` section of the config sets the most it keeps:
by default 30 days and 10,000 messages, and 24 hours and 50 turns, per
conversation, with at most 1024 MB of voice (`voice_total_mb`) and 1024 MB
of text (`text_total_mb`) in all; past those the oldest go first.
Channels' admins and the two people in a contact conversation can keep
less, down to nothing; each person can also ask to be given less. Turns
shorter than half a second are not kept, and of a longer one only the
first 640 KiB of sound (minutes of speech) is kept, so a stored turn
always fits one answer; the rest is only live. Nothing is kept for a
conversation that has no group on the server yet. Closing a contact
conversation, or deleting a channel with `heimdall-server channel delete`,
deletes its stored history too. The database overwrites what it deletes
and hands freed space back to the file system each minute. `[announcements] keep_days` (7 by default) is how
long announcements wait for those who were away, and `server.motd` or
`server.motd_file` sets a message of the day.

## Status

Available, away or busy, plus an optional short message, shown to your
contacts and channels while you are online. It is kept in your vault and
sent, encrypted, to the conversations you are in; the server never sees it.

## Push notifications

For phones that do not stay connected, the server sends UnifiedPush / Web
Push notifications: someone talking in a conversation the phone watches, or
something new in your inbox, such as a contact invitation. A phone watches a
room under a random name, so the server does not learn whose phone it is;
devices that are listening already get no push. Each event is encrypted to
the device (RFC 8291) and signed with the server's
VAPID key (RFC 8292), made on first start and published in `Welcome` and
the discovery document. Endpoints must be `https` on public addresses; the
server checks again when resolving them, so users cannot point it inside its
own network. A watch lasts 30 days unless the phone sets it again, one
account may set at most 600 an hour, and the server sends at most 32
pushes at once and 10 a second to any one push host (after a burst of 100),
so watches cannot be used to flood someone's URL. Set
`[push] enabled = false` to turn it off. The phone app that
uses this is still to come.

## Managing it

These work whether the server is running or not:

- `user add NAME [--admin]`, `user passwd NAME` (also logs out its
  browsers and devices), `user list`, `user make-admin NAME`,
  `user remove-admin NAME`, `user disable NAME` (also logs out its
  devices), `user enable NAME`, `user delete NAME`,
  `user second-factor-off NAME` (for someone who lost their authenticator
  app, passkeys and backup codes). `--password-stdin` reads the password
  from standard input for scripts; it stays in this program, which makes
  the OPAQUE record itself. A running server
  checks its open connections every 30 seconds, so a password changed or
  an account disabled or deleted here ends them within that time, and
  admin rights given or taken show up in them.
- `signups list`, `signups close`, `signups require-approval`,
  `signups open`, `signups approve NAME`, `signups reject NAME`.
- `invite create [--uses N] [--days N]` shows a new invitation's code and
  link, this once; `invite list` the ones still usable; `invite revoke
  ID` withdraws one.
- `channel list`: names only, and how many invite-only channels there
  are; `channel delete NAME` (with its stored history); `channel reset
  NAME` starts a broken or taken-over channel's conversation over, and
  `channel reset-room ROOM` does it by room id, for an invite-only channel;
  `channel purge NAME` deletes its stored history and welcome message.
  `room purge ROOM` does the same for any room; for a room a channel moved
  away from, it forgets the room altogether. `channel delete` also forgets
  the rooms the channel moved away from.
- `announce TEXT` sends an announcement to everyone; `motd TEXT` sets the
  message of the day, `motd --clear` clears it and `motd --reset` goes back
  to the config's. A running server sends them within a minute.
- `config init --domain DOMAIN`, `config check`.

## Limits

So that one account, or a flood of connections, cannot take the server
down for everyone, it keeps some limits. All are counted in memory only,
record nothing about who did what, and start over when the server
restarts.

- **What waits to go out:** at most 8 MiB to one connection and 256 MiB
  to all of them together. A connection past its own share, or the one
  with the most waiting when the total runs out, is closed at once; its
  app reconnects and catches up.
- **Connecting over QUIC:** addresses are checked with a Retry, and
  connections not logged in yet are capped (see Connections above).
- **Logging in:** 10 tries a minute per address (an IPv6 /64), and 30 per
  IPv6 /48; after 10 wrong passwords for one name within a quarter of an
  hour, that name cannot log in with a password, from anywhere, until the
  quarter hour is over (saved logins on devices keep working). Each
  password login counts when it starts and is taken back when it turns out
  right. Second-factor codes count toward the same limit, and three wrong
  ones end a login.
- **Notes for someone's inbox** (contact requests, invitations): 20 for
  one account, then 6 a minute; 100 in all, then 60 a minute.
- **Push:** see Push notifications above.
- **Messages and history:** 30 messages a minute per account; a nudge
  every 5 seconds per account, and one a minute to a channel; 120
  history requests a minute, in bursts of up to 600; 60 removals of
  stored items or changes to a conversation's history setting a minute,
  in bursts of up to 300. One answer with stored history holds at most
  200 items and 512 KiB of them, and says if more follow.
- **Stored history:** what one account sends is kept up to 64 MiB an
  hour, in bursts of up to 16 MiB; past that its messages and turns still
  reach whoever is there, but are not kept (a message then has no
  number).
- **Conversations:** one account may change its groups (an MLS commit)
  at most 30 times a minute, and the server keeps only each room's last
  64 commits, as many as a device catching up can use.

The sizes that depend on how big the server is can be changed in the
`[limits]` section of the config: see below.

## Large servers

The defaults suit a few thousand people on a small machine (2 cores,
2 GB). What grows with a server:

- **Bandwidth, mostly.** Audio is about 60 kbit/s for each person
  listening to someone talk, with all overheads. The server sends each
  listener their own copy, so one person talking in a channel of 500 sends
  about 30 Mbit/s. Outgoing bandwidth is usually the first limit to hit;
  CPU and memory barely move with audio.
- **Memory.** Each connection costs little while it keeps up; what can
  grow is what waits to go out to slow clients, which
  `total_send_queue_mb` caps. Keep that well under the server's memory
  limit (`MemoryMax` in the systemd unit, 1 GB as shipped).
- **Logins.** The slow part of checking a password (Argon2id) runs on the
  person's device, not the server: an OPAQUE login costs the server a few
  elliptic-curve operations.
- **Open files.** One per connection; the systemd unit allows 65,536.

For a server of tens of thousands, on 8 cores and 8 GB:

```toml
[limits]
total_send_queue_mb = 2048
database_connections = 16
quic_waiting = 4096
pushes_at_once = 256
pushes_per_second_per_service = 200
push_burst = 2000
```

and in the systemd unit (`systemctl edit heimdall`):

```ini
[Service]
MemoryMax=6G
TasksMax=4096
LimitNOFILE=262144
```

The database is SQLite in WAL mode, which keeps up with a server this
size: the server writes on logins, contact and channel changes, and
group changes, never for audio. Put it on an SSD.

The push limits matter most when one push service (such as the one most
Android phones use) carries most of the server's notifications: a big
channel going live sends one push per watching phone.

## Logs

Logs go to standard error, which systemd sends to the journal
(`journalctl -u heimdall -f`). Set `[logging] directory` to also keep a log
file per day (the last 14 are kept), and `format = "json"` for
machine-readable lines. The level comes from `[logging] level` unless `RUST_LOG` is set. At `info` you get
startup, logins and failed logins with the client's address, sign-ups and
admin actions. Nothing about rooms is logged.

## Tests

```
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database
and talk to it as the apps do, using the protocol's encryption crate to act
as real clients. The admin commands are tested by running the built binary.
The web pages' tests are in `crates/heimdall-web`. To check the server
builds without them: `cargo clippy -p heimdall-server-bin
--no-default-features`.

## Not done yet

- An invite-only channel cannot be taken off the server with `channel
  delete`, which takes a name; `channel reset-room` and `room purge` work on
  it by room id.
- No federation yet, only the addresses, discovery document and signed
  channel rules it will use. Servers will vouch for each other with signed
  requests, not OAuth.

## How Heimdall is made

Much of Heimdall's code and documentation is written with AI coding tools,
mainly Claude, directed by its maintainer, a programmer who uses a screen
reader every day. The maintainer reviews the AI's changes before they go in,
and changes are formatted, linted and tested on Windows and Linux before
they're committed. Security-sensitive parts are built on established
libraries (OpenMLS, SFrame, OPAQUE, WebAuthn, SQLCipher and others) rather
than written from scratch, and AI reviews of the design and code are run
along the way, but none of that replaces an independent audit.

AI can get things wrong in ways that aren't obvious, including in security
code. If something looks wrong, reads oddly or doesn't work with your screen
reader, please report it.

If software made with AI isn't for you, that's completely fine, and no hard
feelings.

## Contributing

See `CONTRIBUTING.md`: setting up (`scripts/setup-dev.sh`), the `dev` and
`main` branches, commit messages, the checks that run before each push and
in CI, versions, the changelog and releases.
