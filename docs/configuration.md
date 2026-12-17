# Configuration

The server reads one TOML file, `hermod.toml`. Only `[server] domain`
is required. Every other key has a default, given below with each key as
"(to start with)". The sections are in the order `config init` writes
them.

## Which file is read

Every `hermod-server` command takes `--config PATH`, or `-c PATH`. The
`HERMOD_CONFIG` environment variable does the same. With neither, the
program reads the file it was built to read: `/etc/hermod/hermod.toml`
for the Arch package and `scripts/install.sh`, and `hermod.toml` in the
current folder for any other build. Builders choose that file with the
`HERMOD_DEFAULT_CONFIG` environment variable at build time.

Relative paths in the file (the database, the log folder, the QUIC
certificate and key, the message-of-the-day file and the federation block
file) are relative to the folder the config file is in.

## Making and checking it

To write a commented file to start from:

```sh
hermod-server config init --domain example.org
```

It refuses to replace a file that exists, with "PATH already exists; add
--force to overwrite it". Add `--force` to overwrite it. It then says
"Wrote PATH. Edit it, then add an account with: hermod-server user add
NAME".

Run in a terminal, `config init` first asks "Talk to the servers of other
domains (federation)?". The answer is no unless you type `y` or `yes`.
Run from a script, it does not ask, and federation is off. Add
`--federation` to turn federation on without the question. It then says
"Federation is on. To change that, set enabled under [federation] in the
file.", or the same with "off". See [`[federation]`](#federation).

After every edit, run:

```sh
hermod-server config check
```

Unknown keys and values out of range are errors, not ignored, so a typo is
caught here instead of when the server starts. The error names the key.
`config check` then shows the settings in use, one per line:

- **Domain**.
- **Listening on**: `[server] bind`.
- **Clients connect to**: `[server] websocket_url`, or "wss:// plus the
  host that serves the discovery document".
- **Web pages**: off, on their own address, or "beside the WebSocket".
  A build without the web pages adds "This build has no web pages,
  whatever the config says."
- **Database**, and **Copy before a database update**: yes or no.
- **Restart estimate told to the apps**, in seconds.
- **Password logins**: how passwords are checked.
- **OPAQUE server key**: its fingerprint once it exists. See
  [what must stay secret](operating.md#what-is-in-the-database-and-what-must-stay-secret).
- **Federation**: "off", "on, with every server that is not blocked" or
  "on, with the N servers on the allow list only". When it is on, two
  more lines follow. **Other servers reach this one at** shows the
  address from `[federation] endpoint`, or the one the server works out.
  **Federation signing key** shows the id and fingerprint of the key the
  server signs with, or "not made yet; the server makes it the first time
  it starts with federation on."
- **Talk time limit**, **Highest voice quality**, **Log level** and
  **Log files**.

The talk time limit and the highest voice quality shown are the config
file's. An Owner may have set others from an app (below).

`config init` and `config check` do not need the server's user, and may be
run as root.

## What Owners change from the apps

The server's Owners change some settings from the apps, in **Server
settings**: the server's name, who can sign up, the talk time limit, the
highest voice quality, the history kept per conversation, the invite
rules, how long announcements
are kept, the channel rules, and how often keys are refreshed and how
long a device may stay away. What an Owner sets is kept in the
database and counts instead of this file. Until an Owner sets one, the
file's value counts, and a change to the file still takes effect. Each is
marked "Owners can change this from the apps" below.

Everything else (the domain, addresses, certificates, storage, the total
size of stored history, limits, logging and push) is set only in this
file, on the server.

If a value kept in the database is out of range, the server logs "a
server setting in the database is out of bounds" and uses the file's
values instead, apart from the name and who can sign up.

## `[server]`

- `domain` (required, no default): the domain people are addressed under,
  as in `kim@example.org`. Letters, digits, dots and hyphens, with an
  optional `:port`, kept in lower case. Choose it once: it is part of
  every address and every public channel's room.
- `bind` (`"127.0.0.1:7373"` to start with): the TCP address for the
  WebSocket (`/ws`), the discovery document and, unless they have their
  own address, the web pages. It speaks plain HTTP, so keep it on
  `127.0.0.1` behind nginx.
- `websocket_url` (not set to start with): where the apps connect, as the
  discovery document gives it. Set it when the server runs on another
  host than the domain, such as `"wss://hermod.example.org/ws"` for
  people addressed as `kim@example.org`. It must start with `wss://`, or
  `ws://` for testing. Not set, it is `wss://`, then the host the
  discovery request came to, then `/ws`.
- `motd` (not set to start with): the message of the day, sent at login:
  what the server is for, its rules, who runs it. At most 2,000
  characters.
- `motd_file` (not set to start with): the message of the day read from a
  file, for one over several lines, relative to the config file's folder.
  Spaces and blank lines at its start and end are dropped. It has the
  same limit as `motd`: a longer one stops the server starting, with
  "server.motd_file PATH is longer than 2000 characters". Set `motd` or
  `motd_file`, not both.
- `restart_seconds` (`10` to start with): how long until the server is
  back after it stops, in seconds. The server tells the apps this when it
  stops; they keep their sessions, wait that long, then connect again by
  themselves. See [stopping and restarting](operating.md#stopping-and-restarting).
- `trusted_proxies` (`[]` to start with, none): the reverse proxies whose
  `proxy_header` names the client, as addresses or networks, such as
  `["127.0.0.1", "::1"]` for nginx on the same machine. The file
  `config init` writes has those two. From any other peer the header is
  ignored. Without it, behind a proxy, every client counts as the proxy
  for rate limits and logs, and the server logs once that a proxy on this
  machine sends the header but is not named here.
- `proxy_header` (`"x-real-ip"` to start with): the header those proxies
  name the client in: `"x-real-ip"`, as the sample nginx site sends;
  `"x-forwarded-for"`; or `"forwarded"` (RFC 7239). Only this one header
  is read, since a proxy passes the others on as the client sent them. A
  list is read from the right: the client is the first address that is
  not a trusted proxy, so a chain of proxies works when each one is in
  `trusted_proxies`.

Admins can change the message of the day while the server runs. That
counts instead of `motd` and `motd_file` until `hermod-server motd
--reset`. See
[announcements and the message of the day](operating.md#announcements-and-the-message-of-the-day).

## `[database]`

- `path` (`"hermod.db"` to start with): the SQLite database file. The
  Arch package and the install script set
  `"/var/lib/hermod/hermod.db"`.
- `backup_before_migrate` (`true` to start with): before a new version of
  the server changes the database's layout, copy the database to
  `PATH.before-NUMBER` beside it, keeping the last three copies. See
  [the copy made before a database update](operating.md#the-copy-made-before-a-database-update).

## `[talk]`

- `max_seconds` (`60` to start with): the talk time limit, how long one
  person can talk at a time, in seconds, from 1 to 600. The server stops
  anyone who talks longer. A channel's Admins can set a shorter limit for
  their channel. Owners can change this from the apps.
- `quality` (`"high"` to start with): the highest voice quality anyone
  talks at in the conversations this server hosts. It is one of
  `"minimal"`, `"ultra-low"`, `"very-low"`, `"low"`, `"medium"`,
  `"standard"` and `"high"`. A channel's staff choose a lowest and a
  highest quality within it, and each person chooses their own within
  what the channel allows. A lower quality takes less of the server's
  network, with one exception that the table shows: `medium` takes
  more than `standard` in 40 ms packets. Owners can change this from
  the apps.

  | Quality | Sound | One packet | Sent for each listener |
  |---------|-------|------------|------------------------|
  | `minimal` | Codec2, 1,200 bit/s, each packet twice | 240 ms | about 4 kbit/s |
  | `ultra-low` | Codec2, 1,600 bit/s, each packet twice | 120 ms | about 6 kbit/s |
  | `very-low` | Opus, 8 kbit/s, each packet twice | 60 ms | about 22 kbit/s |
  | `low` | Opus, 12 kbit/s, each packet twice | 60 ms | about 30 kbit/s |
  | `medium` | Opus, 16 kbit/s, each packet twice | 40 ms | about 41 kbit/s |
  | `standard` | Opus, 24 kbit/s | 10 ms | about 59 kbit/s |
  | `standard` | Opus, 24 kbit/s | 20 ms | about 42 kbit/s |
  | `standard` | Opus, 24 kbit/s | 40 ms | about 33 kbit/s |
  | `high` | Opus, 48 kbit/s | 10 ms | about 83 kbit/s |
  | `high` | Opus, 48 kbit/s | 20 ms | about 66 kbit/s |

  The last column is the sound with what sealing adds to each packet.
  The network's own headers come on top: about 67 bytes for each
  packet over QUIC and IPv4, which is 2 kbit/s at 240 ms, 4 kbit/s at
  120 ms, 9 kbit/s at 60 ms, 13 kbit/s at 40 ms, 27 kbit/s at 20 ms and
  54 kbit/s at 10 ms.

  Below `standard`, each packet carries the packet before it too. A
  listener who loses one packet then hears it whole from the next
  one. At `standard` and `high`, Opus puts a smaller copy of its own
  in each packet, which does the same. So `medium` sends more data
  than `standard` does in 40 ms packets. Choose `medium` or lower for
  what it does on connections that lose packets, and for less data
  choose `standard` with `packet_ms = 40`, or `low` or lower.

  The apps keep to the limit themselves: a device talks at its own
  choice, brought within the channel's range and then down to the
  server's limit. Each talk says its quality when it starts, and the
  server refuses a talk above the highest quality that it or the
  channel allows, whatever its packets: with `"medium"` here,
  `standard` is refused in 10, 20 and 40 ms packets alike.

  The server cannot hear the sound, which is sealed, so it also counts
  it, as a backstop. It counts the sound in each packet: the packet's
  size without the 45 bytes that sealing adds at most. Each talk may
  send the most sound that its own quality, or any quality below it,
  sends in a second, and a quarter as much again, after two seconds'
  worth at once. In bytes a second that is 375 for
  `minimal`, 500 for `ultra-low`, 2,500 for `very-low`, 3,750 for
  `low`, 5,000 for `medium` and for `standard`, and 7,500 for `high`.
  The server drops the sound past that. An app that keeps to the
  limit never reaches it. The count is the same in packets of any
  length. It does not see an app that was changed to say one quality
  and send another that is no more data. The count is kept from one
  talk of an account to its next, and for all its devices together.

  When an Owner changes the limit, the server tells every device in
  every open conversation at once. A talk that is already on goes on
  as it started. For a channel that another server hosts, that server's
  limit counts, and this server holds its own people to it too.
- `packet_ms` (`10` to start with): the shortest packets of voice
  anyone sends in the conversations this server hosts, in
  milliseconds. It is `10`, `20` or `40`. Each person chooses a
  length in their app, or leaves it to the app, which is the default
  there: the app then sends the shortest packets this server allows
  while the connection does well, and longer ones while it does not.
  A shorter packet is heard sooner and takes more data, as the table
  shows: with `10`, voice is heard 10 ms sooner than with `20`, for
  about 43 kbit/s more from the talker and about 44 kbit/s more to
  each person listening, with all overheads. Set `20` or `40` on a
  server with little outgoing bandwidth. With `40`, `standard` goes
  in 40 ms packets and `high` in 20 ms ones, which are the longest it
  has. A quality whose own packets are longer keeps them: `medium`
  goes in 40 ms packets, `low` and `very-low` in 60 ms packets,
  `ultra-low` in 120 ms packets and `minimal` in 240 ms packets.
  Owners can change this from the apps.

  The apps keep to it themselves. The server cannot see how long a
  sealed packet is, so it counts packets. An account may send as many
  packets as the shortest allowed make in a second and half as many
  again, after two seconds' worth at once. That is 150 with `10` and
  75 with `20`. With `40` it is 75 where `high` is allowed, and 37
  where it is not. The server drops the packets past that. When an
  Owner changes it, the server tells every device in every open
  conversation at once, and a talk that is already on goes on as it
  started.

## `[push]`

Push notifications, through UnifiedPush and Web Push, for phones that are
not connected.

- `enabled` (`true` to start with): send push notifications to devices
  that asked for them.
- `contact` (not set to start with, which means `https://` and the
  domain): how push services can reach you, sent with each push
  (RFC 8292). A `mailto:` or `https://` URL.

## `[history]`

The most the server keeps of each conversation's history: text and voice
messages, encrypted on the devices, which the server stores but cannot
open. Each limit is reached by count or by age, whichever comes first.
Conversations and people can choose to keep less; see
[stored history](operating.md#stored-history).

- `text_days` (`30` to start with): days a text message is kept, at most
  3,650.
- `text_per_conversation` (`10000` to start with): text messages kept per
  conversation, at most 1,000,000.
- `voice_hours` (`24` to start with): hours a voice message is kept, at
  most 8,760.
- `voice_per_conversation` (`50` to start with): voice messages kept per
  conversation, at most 100,000.
- `voice_total_mb` (`1024` to start with): megabytes (MiB) all stored
  voice together may take. Past it, the oldest voice messages are deleted
  first.
- `text_total_mb` (`1024` to start with): megabytes (MiB) all stored text
  together may take. Past it, the oldest text messages are deleted first.

With federation on, what your server keeps of the conversations that any
one other server hosts takes at most a quarter of each total. Past that
share, the oldest of that server's conversations go first, so one server
cannot push out what is kept of your other conversations.

Zero keeps none: with `text_days` and `voice_hours` at 0, the server
stores nothing and is live only. Owners can change the first four from
the apps; the two totals are set only here.

## `[invites]`

Server invites let someone sign up from the apps even when sign-ups are
closed or need approval. Admins can always create them. See
[server invites](accounts.md#server-invites). Owners can change these
from the apps.

- `members` (`false` to start with, off): let every account create
  invites, each for one person.
- `days` (`7` to start with): days an invite lasts unless its creator
  says otherwise, from 1 to 365. Also the most a member's invite can last.
- `per_member` (`5` to start with): unused invites one member, not an
  Admin, can have at once, at most 1,000.

## `[reports]`

Reports are what people choose to show your Admins. See
[reports](accounts.md#reports). Every setting has a default, so the
section can be left out.

- `keep_days` (`90` to start with, from 0 to 3,650): days the server
  keeps what a resolved report held, its note, items and recordings,
  after it is resolved. With `0` they are deleted within a minute.
- `open_days` (`180` to start with, from 1 to 3,650): days an open
  report waits for a Moderator. After that it ends as no action and
  what it held is deleted.
- `summary_days` (`365` to start with, from 1 to 3,650): days the
  server keeps a report's summary after it is resolved or withdrawn:
  who reported whom or what, what happened, the dates and the outcome.
- `audit_days` (`730` to start with, from 1 to 3,650): days the server
  keeps the record of what the staff did with reports.
- `per_hour` (`5` to start with, from 1 to 1,000) and `per_day` (`20`
  to start with, from 1 to 10,000): the reports one account may send
  an hour and a day. An account made in the last day may send 1 a day,
  whatever these say.
- `max_bytes` (`1000000` to start with, from 10,000 to 1,000,000): the
  largest report the server takes, in bytes, recordings included. It
  holds for a report that another server passes on too.

The server reads these when it starts.

## `[announcements]`

- `keep_days` (`7` to start with): days an announcement waits for people
  who were not logged in, from 1 to 365. Owners can change this from the
  apps.

## `[keys]`

What is said in a conversation is encrypted with keys its members'
devices share. These settings say how often the server asks them to
make fresh ones, and how long a device may stay away before they take it
out. The server holds none of the keys: one member's device makes each
change, and every other member's device checks it against what it saw
itself.

- `refresh_hours` (`24` to start with): hours between fresh keys for a
  conversation where anything was said since the last, from 4 to 168 (a
  week). Fresh keys bound how far back keys copied from a device reach.
  Each device also renews its own keys about once a week. Owners can
  change this from the apps.
- `idle_days` (`90` to start with): days a device may stay away before
  the members' devices take it out of the conversations it is in, from 30
  to 365. Owners can change this from the apps. The server signs an
  observation for each affected device, measured from the last key
  renewal or from adoption if the earlier time is unknown. A device
  carrying the removal must also have evidence for the full interval.
  A missing observation leaves the conversation paused. An eligible
  device that was taken out can join again when it is used.

## `[channels]`

Who may create channels, how many and how big, and which channels everyone
joins. "Staff" here are the server's Moderators, Admins and Owners; see
[server roles](accounts.md#server-roles). Owners can change these from the
apps.

- `public` (`"staff"` to start with): who may create public channels,
  on this server only or open to other servers. The same rule covers
  making an invite-only channel public, and putting an invite-only
  channel on the server's [public list](operating.md#the-public-list).
  A new server's public channels are its staff's to create. The values:
  - `"everyone"`: every account.
  - `"staff"`: the server's Owners, Admins and Moderators.
  - `"admins"`: the server's Owners and Admins. A Moderator is refused
    with "Only the server's Admins and Owners can create public
    channels here."
  - `"nobody"`: no account, the Owners included.
- `private` (`"everyone"` to start with): who may create invite-only
  channels, with the same choices. The same rule covers making a public
  channel invite-only.
- `per_account` (`0` to start with, no limit): the most public channels
  one account may have created and still have, at most 100,000. It does
  not count invite-only channels. Staff are not limited.
- `private_per_account` (`25` to start with): the most invite-only
  channels one account may have created and still have, at most 100,000;
  `0` is no limit. It does not count public channels. Staff are not
  limited. Deleting a channel frees its slot. At the limit, the person
  reads "You have 25 invite-only channels, the most this server allows
  one account. Deleting one frees a slot." An Admin can give one account
  its own number with `hermod-server user channels NAME N`; see
  [account commands](accounts.md#account-commands).

Both limits count the channels an account created on this server and that
still exist. A channel the account joined, and a channel on another
server, are not counted. A channel that is made public or made
invite-only is counted with the channels of its new kind, for the account
that created it, and the change is refused when that account has no room:
"The account that made this channel has 25 invite-only channels, the most
this server allows one account. Deleting one frees a slot." Separately,
each account other than staff may create at most 100 channels in all, of
both kinds together; deleting a channel does not give one of those back.

- `private_members` (`100` to start with): the most members one
  invite-only channel may have, at most 100,000; `0` is no limit.
- `public_members` (`1000` to start with): the most members one public
  channel may have, at most 100,000; `0` is no limit.

A channel's members are the accounts that opened it in the last 30 days.
Staff count like anyone else. With federation on, accounts of other
servers count too: the server that hosts a channel holds it to its own
number, whatever number the other servers have. When a channel has that
many members, an account that is not one of them does not get in, and
its app says "General is full: it has 100 members, the most this server
allows." For an invite-only channel, only someone who holds one of its
join tickets, or is on its staff, is told so: its key alone is answered
as it is when there is room, with a request for a ticket. Those who are
members already keep opening it. Lowering a number
puts nobody out.

A member's place is free again in these cases:

- The person leaves the channel in their app. Closing the channel, or
  disconnecting it, is not leaving.
- The channel's rules ban the account, or its whole server.
- Your staff block the account from the channel. It holds no place
  while it is blocked. When it is let back in it is a member again,
  even if the channel then has more members than its number: nobody is
  put out to make room.
- The account does not open the channel for 30 days.
- One of the channel's staff kicks the account from an invite-only
  channel.

Kicking someone from a public channel does not free their place: a
kicked account opens the channel again. A kick there takes someone out
of the conversation for the moment, and a Moderator can kick. Taking a
place away for good is what a ban does, and only an Admin or Owner
bans. If a kick freed the place, a Moderator's kick in a full public
channel would work as a ban until someone else left.

Kicking someone from an invite-only channel ends their membership,
whether or not they are connected. Their place is free and the invite
links they made end. They come back only with a new invite link: the
link they joined with before does not let them in again, even if it
has uses left. Anyone who may invite can give them one. A ban keeps
someone out whatever link they hold.

The accounts of one other server hold at most half of a channel's
places, rounded up: 500 of 1,000, 50 of 100, 2 of 3. This keeps one
server from filling a channel with accounts it made up. When a server
has that many members in a channel, another of its accounts does not
get in, and its app says "General on example.org takes no more
members from example.net: it has 500 members from there, the most it
allows one other server." Your own server's accounts are not held to a share, and a
limit has none. Admins can change a public channel's own limit on
the `/admin` web page. See [member limits](operating.md#a-channels-own-member-limit).

- `auto_join` (`[]` to start with, none): public channels everyone's apps
  join once, such as `["Lobby"]`, at most 20.

Admins can also block public channel names from the apps; see
[server roles](accounts.md#server-roles).

```toml
[channels]
public = "everyone"
private = "staff"
per_account = 5
private_per_account = 10
private_members = 50
public_members = 500
auto_join = ["Lobby"]
```

## `[web]`

The web pages: sign-up, log-in, the account and admin pages, and the
OAuth endpoints apps use to log in through the browser. See
[Web pages and logging in through the browser](web-pages-and-oauth.md).

- `enabled` (`true` to start with): serve them. Off, their addresses are
  not found, accounts are made from the apps or with `hermod-server user
  add`, and apps cannot log in through the browser.
- `bind` (not set to start with): serve them on a TCP address of their
  own, such as `"127.0.0.1:7374"`, instead of beside the WebSocket on
  `[server] bind`. It cannot be the same address as `[server] bind`.
  `/ws` and `/.well-known/hermod` stay on `[server] bind`.

A server built without the web pages ignores this section. If the file
turns them on with `enabled = true`, it logs "the config turns the web
pages on, but this build of the server has none: they are off".

## `[logging]`

- `level` (`"info"` to start with): a level (`error`, `warn`, `info`,
  `debug` or `trace`) or a filter such as `"info,hermod_server=debug"`.
  The `RUST_LOG` environment variable overrides it. `systemctl reload
  hermod` reads it again without a restart. See [logs](operating.md#logs)
  for what each level holds.
- `directory` (not set to start with): also write logs to a file per day
  in this folder, keeping the last 14, and a crash file there if the
  server panics. Logs always go to standard error too, which systemd sends
  to the journal. Under the service, use `/var/log/hermod`.
- `format` (`"text"` to start with): `"text"` or `"json"`.
- `addresses` (`"failures"` to start with): which lines carry the client's
  IP address: `"all"` (logins, sign-ups and failed logins), `"failures"`
  (failed logins only, for tools that ban addresses) or `"none"`. Logging
  every address is off to start with.

## `[quic]`

QUIC over UDP is what the apps try first. It does not go through nginx;
see [TLS and the reverse proxy](tls-and-nginx.md).

- `enabled` (`true` to start with): take QUIC connections. Off, the apps
  use the WebSocket. With [federation](#federation) on, other servers
  open their voice links to the same port, and with QUIC off nobody
  talks across servers with this one. See
  [the voice link between servers](tls-and-nginx.md#the-voice-link-between-servers).
- `bind` (`"[::]:7373"` to start with): the UDP address. `[::]` is every
  address, IPv6 and IPv4; where IPv6 is turned off, the server logs
  "cannot listen on UDP ..., so IPv4 only" and uses `0.0.0.0`. Open this
  port in the firewall.
- `host` (not set to start with): the host the apps reach QUIC at, when
  it is not the WebSocket's host.
- `cert` (not set to start with): a PEM certificate chain, such as Let's
  Encrypt's `fullchain.pem`.
- `key` (not set to start with): its PEM private key, such as
  `privkey.pem`. Set both `cert` and `key`, or neither.

Without `cert` and `key`, the server makes its own certificate the first
time it starts, keeps it in the database, and publishes its SHA-256 in the
discovery document for the apps to accept. With them, the apps check the
certificate as a browser does, and the server loads renewed files by
itself within ten minutes. The files must be readable by the `hermod`
user. If QUIC cannot start, because the port is taken or the files cannot
be read, the server logs "QUIC is off, clients will use the WebSocket"
with the reason, and runs with the WebSocket alone.

## `[limits]`

What depends on the server's size. Hermod hasn't been tested with many
people yet; the defaults leave room for about 1,000. If the log says a
limit was reached, raise that one, and keep `total_send_queue_mb` well
under the service's `MemoryMax`. Each must be at least 1. In the file `config init`
writes, these lines are commented out.

- `connections_per_account` (`20` to start with, at most 1,000):
  connections one account may have at once, its devices and apps.
- `rooms_per_connection` (`500` to start with, at most 100,000):
  conversations one connection may have open at once.
- `send_queue_mb` (`8` to start with, at most 1,024): megabytes (MiB) that
  may wait to go out to one slow client before it is disconnected. No more
  than `total_send_queue_mb`.
- `total_send_queue_mb` (`256` to start with, at most 1,048,576): megabytes
  (MiB) that may wait to go out to all clients together. Keep it well
  under the service's `MemoryMax`.
- `database_connections` (`8` to start with, at most 256): database
  connections. SQLite writes one at a time, and reads go in parallel.
- `quic_waiting` (`256` to start with, at most 1,048,576): QUIC
  connections that have not logged in yet, from everywhere together.
- `quic_waiting_per_address` (`16` to start with, at most 1,048,576): the
  same, from one address. An IPv6 /64 counts as one address.
- `pushes_at_once` (`128` to start with, at most 100,000): push
  notifications being sent at once.
- `pushes_per_second_per_service` (`200` to start with, at most
  1,000,000): push notifications a second to one push service host, after
  a burst of `push_burst`.
- `push_burst` (`1000` to start with, at most 1,000,000): the burst allowed
  before that rate applies.

## `[federation]`

Federation lets this server talk to the servers of other domains. It is
off to start with. Read [federation](operating.md#federation) before you
turn it on: it says what other servers learn, and what to add to nginx.

- `enabled` (`false` to start with): talk to other servers. The server
  must be restarted after you change it.
- `mode` (`"open"` to start with): `"open"` talks to every server that is
  not blocked. `"allowlist"` talks only to the servers in `allow`, and to
  those you allow with `hermod-server federation allow`.
- `allow` (empty to start with): the domains the server talks to when
  `mode` is `"allowlist"`. In `"open"` mode it changes nothing.
- `block` (empty to start with): domains the server never talks to. A
  block wins over `allow`.
- `block_file` (not set to start with): a file of more domains to block,
  one on each line. Empty lines and lines that start with `#` are
  skipped. A line that is not a domain is skipped, and the log says so.
  The server reads the file again within 5 seconds of a change. If the
  file cannot be read, nothing in it is blocked, and the log says "the
  block file could not be read, so nothing in it is blocked".
- `endpoint` (not set to start with): the address other servers reach
  this one at. It must start with `https://` and end in `/s2s/1`. Not
  set, it is `/s2s/1` on the host of `[server] websocket_url`, or on the
  domain when that is not set either.
- `contact` (not set to start with): a `mailto:` or `https://` address
  where the operators of other servers can write to you, at most 256
  bytes long. It is published in the discovery document.
- `key_days` (`365` to start with, from 1 to 3,650): the days a signing
  key is used before the server replaces it.
- `key_overlap_days` (`7` to start with, from 1 to 30): the days a
  replaced key stays published, so that what it signed still checks out.
- `new_accounts` (`"federated"` to start with): how an account starts
  when it is created, by sign-up or with `user add`. `"federated"`:
  other servers can find the account and it can reach them, once
  federation is on. `"local"`: the account is local to this server. Other
  servers get the answer for an account that does not exist, and the
  account reaches no other server. The person can change this in their
  app, with **Local to this server**, unless an Admin set it. The setting changes new accounts only: the accounts that
  exist stay as they are. See
  [local accounts](accounts.md#local-accounts).
- `test_peers` (empty to start with): for tests only. It maps a test
  server's domain to the address it runs at, such as
  `{ "example.net.hermod.test" = "http://127.0.0.1:7474" }`. Only
  domains under `.test` or `.localhost` are taken. Only they are reached
  over plain HTTP or on a local address. The setting works in every
  build, so that two test servers can be tried with the program as it
  ships. While it is set, the server writes a warning to its log each
  time it starts.

A domain in `allow`, `block` and the block file is a name such as
`example.net`. It is not an IP address, and it has no port. A server
whose own `[server] domain` has a port cannot federate, unless it is a
test server under `.test` or `.localhost`.

The lists you change with `hermod-server federation block`, `allow` and
`unblock` are kept in the database, beside the ones in this file. See
[which servers yours talks to](operating.md#which-servers-yours-talks-to).

## `[federation.limits]`

What one other server may ask of yours, and what a server that hosts
conversations for your people may send to yours. In the file
`config init` writes, these lines are commented out.

- `requests_per_second` (`20` to start with, from 1 to 100,000): signed
  requests one server may send a second, after a burst of ten seconds'
  worth. Past that, your server answers with status 429 and the seconds
  to wait.
- `lookups_per_minute` (`600` to start with, from 1 to 1,000,000): the
  accounts and public channels one server may look up a minute. Each
  name counts, however many go in one request.
- `notes_per_minute` (`60` to start with, from 1 to 1,000,000): the
  notes, such as contact requests and channel invites, one server may
  leave in your people's inboxes a minute.
- `notes_per_sender_per_minute` (`6` to start with, from 1 to
  1,000,000): the notes one account on another server may leave a
  minute.
- `link_requests_per_second` (`100` to start with, from 1 to 100,000):
  the requests one server may pass on a second from its people's
  devices, for conversations your server hosts, after a burst of ten
  seconds' worth. Past that, the device is told "Your server is sending
  too fast. Slow down."
- `link_kilobytes_per_second` (`1024` to start with, from 1 to
  100,000): the kilobytes one server may send a second over its link
  for conversations your server hosts, requests and audio together,
  after a burst of ten seconds' worth. Past that, audio is dropped and
  a request is refused with "Your server is sending too fast. Slow
  down." A server that is refused more than 200 times in a minute on
  its link loses the link and may not open another for 5 minutes. The
  count is a running one: 200 refusals at once are let pass, and one
  more for each third of a second after that. Audio that is dropped
  for being past this limit counts in the same way, on the voice
  link: after more than 200 dropped pieces of audio in a minute, your
  server closes that server's voice link and its link, and it may not
  open either for 5 minutes.
- `link_connections` (`2000` to start with, from 1 to 1,000,000): the
  devices of one server's people that may have conversations open on
  your server at the same time. Past that, the device is told "Too many
  people from your server are connected there." It is also how many
  accounts your server had not seen before one server may bring in an
  hour, counted as 100 when it is set lower. Past that, the device is told "Too
  many new people from your server joined there in the last hour. Try
  again later.", and nothing is kept of the account.
- `reports_per_hour` (`20` to start with, from 1 to 100,000): the
  reports the Admins of one server may pass on to yours an hour.
  Past that, your server answers with status 429 and the seconds to
  wait.
- `queue_megabytes` (`64` to start with, from 1 to 100,000): the
  megabytes of encrypted messages your server holds for one server that
  it cannot reach. Past that, it drops the oldest, and that server's
  people are told that messages may be missing.
- `queue_total_megabytes` (`1024` to start with, from 1 to 1,000,000):
  the megabytes of encrypted messages your server holds for all other
  servers together. Each server that follows a conversation gets its
  own copy of what the conversation keeps, and any number of servers
  can follow a public channel and then stop answering. Past the total,
  the server most is held for loses its oldest, and its people are told
  that messages may be missing. A server that takes what it is sent has
  next to nothing held, and loses nothing. The log has "too much is
  held for other servers together: dropped the oldest items held for
  the one most is held for", with that server's domain as `peer`.
- `new_peer_percent` (`25` to start with, from 1 to 100): the share of
  each limit, in percent, that a server gets during the first day your
  server has to do with it. It does not apply to `queue_megabytes`,
  to `queue_total_megabytes`, or to the three `hub_` limits below.

The next three limit a server that hosts conversations your people are
in. Your server opens a link to it, and that server sends what happens
in those conversations over the link. Audio does not count toward
these: it comes on the voice link, where each person talking is held to
the rate of one voice.

- `hub_events_per_second` (`500` to start with, from 1 to 100,000): the
  room events that server may send a second for your people, after a
  burst of ten seconds' worth. A room event is someone joining, starting
  to talk or sending a message. One event counts once, however many of
  your people it is for. Past that, your server closes the link and
  opens it again after a minute. Your people are told the server cannot
  be reached, and their conversations there open again by themselves.
  Your server does not leave events out instead: your people would then
  see a different conversation from everyone else.
- `hub_kilobytes_per_second` (`1024` to start with, from 1 to 100,000):
  the kilobytes that server may send a second over the link, after a
  burst of ten seconds' worth. Stored messages that do not fit are not
  taken: that server keeps them and sends them again after a wait.
  Stored messages that it sends while no link is open count against
  the same number, and a batch that does not fit is refused with
  status 429. If
  it sends stored messages that do not fit more than 20 times in a
  minute, or a room event that does not fit, your server closes the
  link and opens it again after a minute.
- `hub_deliveries_per_minute` (`6000` to start with, from 1 to
  1,000,000): the stored messages, voice messages and deletions that
  server may deliver a minute. Past that, the rest is not taken: that
  server keeps it for up to 24 hours and sends it again after a wait.

- `tree_kilobytes_per_second` (`8192` to start with, from 1 to
  1,000,000): the kilobytes of encrypted groups' ratchet trees one
  server may send a second over its link, either way, after a burst of
  ten seconds' worth. A device that joins a conversation's group gets
  the group's tree, and sends the tree of the group with it in: near
  the largest, that is several megabytes. Trees count here only, not
  toward `link_kilobytes_per_second`, `hub_kilobytes_per_second` or
  `hub_events_per_second`, so that a few joins at once do not close the
  link for everyone else on it. Past this limit, as past those, a
  server that hosts conversations has its link closed and opened again
  after a minute, and a request from another server is refused.

## Environment variables

- `HERMOD_CONFIG`: the config file, as `--config`.
- `RUST_LOG`: the log filter, overriding `[logging] level`.
- `HERMOD_ALLOW_ROOT`: set to `1` to let the server and its commands run
  as root, for containers with no other user. Off to start with.
- `HERMOD_DEFAULT_CONFIG`: at build time only, the config file read
  when none is named.

## A complete example

People addressed as `kim@example.org`, the server on
`hermod.example.org`, with a Let's Encrypt certificate for QUIC:

```toml
[server]
domain = "example.org"
bind = "127.0.0.1:7373"
websocket_url = "wss://hermod.example.org/ws"
motd = "Welcome to example.org. Be kind."
restart_seconds = 10
trusted_proxies = ["127.0.0.1", "::1"]
proxy_header = "x-real-ip"

[database]
path = "/var/lib/hermod/hermod.db"
backup_before_migrate = true

[talk]
max_seconds = 60
quality = "high"
packet_ms = 10

[push]
enabled = true
contact = "mailto:admin@example.org"

[history]
text_days = 30
text_per_conversation = 10000
voice_hours = 24
voice_per_conversation = 50
voice_total_mb = 1024
text_total_mb = 1024

[invites]
members = false
days = 7
per_member = 5

[announcements]
keep_days = 7

[keys]
refresh_hours = 24
idle_days = 90

[channels]
public = "staff"
private = "everyone"
per_account = 0
private_per_account = 25
private_members = 100
public_members = 1000
auto_join = []

[web]
enabled = true

[logging]
level = "info"
directory = "/var/log/hermod"
format = "text"
addresses = "failures"

[quic]
enabled = true
bind = "[::]:7373"
cert = "/etc/hermod/tls/fullchain.pem"
key = "/etc/hermod/tls/privkey.pem"
```
