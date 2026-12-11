# Configuration

The server reads one TOML file, `heimdall.toml`. Only `[server] domain`
is required; every other key has a default.

## Which file is read

Every `heimdall-server` command takes `--config PATH` (or `-c PATH`). The
`HEIMDALL_CONFIG` environment variable does the same. With neither, the
server reads the default it was built with: `/etc/heimdall/heimdall.toml`
for the Arch package and `scripts/install.sh`, and `heimdall.toml` in the
current folder otherwise. Builders choose that default with the
`HEIMDALL_DEFAULT_CONFIG` environment variable at build time.

Relative paths inside the file (the database, the log folder, the QUIC
certificate and key, the message-of-the-day file) are relative to the
folder the config file is in.

## Making and checking it

Write a commented starting file:

```sh
heimdall-server config init --domain example.org
```

It refuses to replace a file that exists; add `--force` to overwrite it.

After every edit:

```sh
heimdall-server config check
```

Unknown keys and bad values are errors, not silently ignored, so a typo is
caught here rather than at startup. `config check` also shows the settings
in use: the domain, the listening address, where clients connect, whether
the web pages are on, the database and whether it is copied before an
update, the restart estimate, the talk limit, the log level and log
folder, and the fingerprint of the server's OPAQUE key once it exists.

## What owners change from the apps

The server's owners change some settings from an app (Admin, Server
settings): its name, who can sign up, the talk time limit (`[talk]`), the
history kept (`[history]`), the invite rules (`[invites]`), how
long announcements are kept (`[announcements]`) and the channel rules
(`[channels]`). What they set is kept in
the database and counts instead of this file; until they set one, it is
as here. Everything else is set only here, on the server.

## `[server]`

| Key | Default | Meaning |
|-----|---------|---------|
| `domain` | none: required | The domain users are addressed under, as in `kim@example.org`. Letters, digits, dots and hyphens, with an optional `:port`; stored in lower case. Choose it once: it is part of every address and every public channel's room. |
| `bind` | `"127.0.0.1:7373"` | The TCP address for the WebSocket (`/ws`), the discovery document and, unless they have their own address, the web pages. Plain HTTP: keep it on `127.0.0.1` behind nginx. |
| `websocket_url` | not set | Where clients connect, as published in the discovery document. Needed when the server runs on another host than the domain, such as `"wss://heimdall.example.org/ws"` for users addressed as `kim@example.org`. Must start with `wss://` (or `ws://` for testing). Not set, it is `wss://` plus whichever host the discovery request came to, then `/ws`. |
| `motd` | not set | The message of the day, sent at login: what the server is for, its rules, who runs it. At most 2,000 characters. |
| `motd_file` | not set | The message of the day read from a file, for a longer one. Set `motd` or `motd_file`, not both. |
| `restart_seconds` | `10` | How long until the server is back after a restart, in seconds. A server that is stopped tells the apps this; they keep their sessions, wait that long, then connect again by themselves. See [stopping and restarting](operating.md#stopping-and-restarting). |
| `trusted_proxies` | `[]` | Reverse proxies whose header names the client (`proxy_header`), as addresses or networks: `["127.0.0.1", "::1"]` for nginx on the same machine, as the sample config has. From any other peer the header is ignored, and the server logs once that it saw one from this machine. Without it behind a proxy, every client counts as the proxy for rate limits. |
| `proxy_header` | `"x-real-ip"` | The header those proxies name the client in: `"x-real-ip"` (the sample nginx site), `"x-forwarded-for"`, or `"forwarded"` (RFC 7239). Most other proxies send `"x-forwarded-for"`. Only this one is read, since a proxy passes on the others as the client sent them. A list is read from the right: the client is the first address that is not a trusted proxy, so a chain of proxies works when each is in `trusted_proxies`. |

Admins can change the message of the day while the server runs (see
[announcements and the message of the day](operating.md#announcements-and-the-message-of-the-day));
that overrides the config until `heimdall-server motd --reset`.

## `[database]`

| Key | Default | Meaning |
|-----|---------|---------|
| `path` | `"heimdall.db"` | The SQLite database file. The Arch package and install script set `"/var/lib/heimdall/heimdall.db"`. |
| `backup_before_migrate` | `true` | Before a new version of the server changes the database's layout, copy the database to `PATH.before-NUMBER` beside it, keeping the last three copies. See [the copy made before a database update](operating.md#the-copy-made-before-a-database-update). |

## `[talk]`

| Key | Default | Meaning |
|-----|---------|---------|
| `max_seconds` | `60` | The talk time limit: how long one person can talk at a time, in seconds, from 1 to 600. The server stops anyone who talks longer. Channel admins can set a shorter limit for their channel. Once the server's owners set it from an app, what they set counts instead. |

## `[quic]`

QUIC is the apps' first choice. It does not go through nginx; see
[TLS, nginx and QUIC](tls-and-nginx.md).

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | Take QUIC connections. Off, the apps use the WebSocket. |
| `bind` | `"[::]:7373"` | The UDP address. `[::]` is every address, IPv6 and IPv4; where IPv6 is turned off, IPv4 alone. Open this port in the firewall. |
| `host` | not set | The host the apps reach QUIC at, when it is not the WebSocket's host. |
| `cert` | not set | A PEM certificate chain, such as Let's Encrypt's `fullchain.pem`. |
| `key` | not set | Its PEM private key, such as `privkey.pem`. Set both `cert` and `key`, or neither. |

Without `cert` and `key` the server makes its own certificate on first
start, keeps it in the database, and publishes its SHA-256 in the
discovery document for the apps to accept. With them, the apps check the
certificate like any HTTPS site's, and the server loads renewed files by
itself within ten minutes. The files must be readable by the `heimdall`
user. If QUIC cannot start (the port is taken, the files cannot be read),
the server logs a warning and carries on with the WebSocket alone.

## `[push]`

Push notifications (UnifiedPush / Web Push) for phones that are not
connected. The phone app that uses them is still to come.

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | Send push notifications to devices that asked for them. |
| `contact` | `https://DOMAIN` | How push services can reach you, sent with each push (RFC 8292): a `mailto:` or `https://` URL. |

## `[history]`

The most the server keeps of each conversation's history: text and voice
messages, encrypted on the devices, which the server stores
but cannot open. Each limit is reached by count or by age, whichever comes
first.

| Key | Default | Meaning |
|-----|---------|---------|
| `text_days` | `30` | Days a text message is kept. |
| `text_per_conversation` | `10000` | Text messages kept per conversation. |
| `voice_hours` | `24` | Hours a voice message is kept. |
| `voice_per_conversation` | `50` | Voice messages kept per conversation. |
| `voice_total_mb` | `1024` | Megabytes all stored voice together may take; past it, the oldest voice messages go first. |
| `text_total_mb` | `1024` | Megabytes all stored text together may take; past it, the oldest messages go first. |

Zero keeps none: a server with `text_days` and `voice_hours` at zero
stores nothing and is live only. What is kept, and the other levels that
can keep less, are in [stored history](operating.md#stored-history).

## `[invites]`

Server invites let someone sign up from the apps even when sign-ups
are closed or need approval. See [server invites](accounts.md#server-invites).

| Key | Default | Meaning |
|-----|---------|---------|
| `members` | `false` | Let every account, not only admins, create invites, each for one person. Admins can always create them. |
| `days` | `7` | Days an invite lasts unless its creator says otherwise, from 1 to 365; also the most a member's can last. |
| `per_member` | `5` | Unused invites one member (not an admin) can have at once, at most 1,000. |

## `[announcements]`

| Key | Default | Meaning |
|-----|---------|---------|
| `keep_days` | `7` | Days an announcement from the admins waits for users who were not logged in, from 1 to 365. |

## `[channels]`

Who may make channels, how many and how big, and which everyone joins.
The server's owners change these from the apps too. "Staff" here are the
server's moderators, admins and owners (see
[owners, admins and moderators](accounts.md#owners-admins-and-moderators)).

| Key | Default | Meaning |
|-----|---------|---------|
| `public` | `"everyone"` | Who may make public channels: `"everyone"`, `"staff"` or `"nobody"`. |
| `private` | `"everyone"` | Who may make invite-only channels, the same way. |
| `per_account` | `0` | Most channels one account may have made and still have; 0 for no limit, at most 100,000. Staff are not limited. Channels made before this version count for nobody. Every account may also make at most 100 channels in all, staff aside. |
| `members` | `0` | Most members one channel may have: accounts that opened it in the last 30 days. 0 for no limit, at most 100,000. A member already counted always comes back; staff count like anyone. |
| `auto_join` | `[]` | Public channels everyone's apps join once, such as `["Lobby"]`, at most 20. None by default. |

Public channel names can also be blocked, by admins from the apps; see
[owners, admins and moderators](accounts.md#owners-admins-and-moderators).

```toml
[channels]
public = "everyone"
private = "staff"
per_account = 5
members = 500
auto_join = ["Lobby"]
```

## `[web]`

The web pages: sign-up, log-in, the account and admin pages, and the
OAuth endpoints apps use to log in through the browser. See
[Web pages and OAuth](web-pages-and-oauth.md).

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | Serve them. Off, their addresses are not found, accounts are made from the apps or with `heimdall-server user add`, and apps cannot log in through the browser. |
| `bind` | not set | Serve them on a TCP address of their own, such as `"127.0.0.1:7374"`, instead of beside the WebSocket on `server.bind`. It cannot be the same as `server.bind`. `/ws` and `/.well-known/heimdall` stay on `server.bind`. |

A server built without the web pages ignores this section.

## `[logging]`

| Key | Default | Meaning |
|-----|---------|---------|
| `level` | `"info"` | A level (`error`, `warn`, `info`, `debug`, `trace`) or a filter such as `"info,heimdall_server=debug"`. The `RUST_LOG` environment variable overrides it. `systemctl reload heimdall` reads it again without a restart. |
| `directory` | not set | Also write logs to a file per day in this folder, keeping the last 14, and a crash file there if the server panics. Logs always go to standard error too, which systemd sends to the journal. The service may write only to `/var/log/heimdall` and `/var/lib/heimdall`. |
| `format` | `"text"` | `"text"` or `"json"`. |
| `addresses` | `"failures"` | Which lines carry the client's IP address: `"all"` (logins, sign-ups and failures), `"failures"` (failed logins only, for tools such as fail2ban) or `"none"`. |

See [logs](operating.md#logs) for what is logged.

## `[limits]`

What depends on the server's size. The defaults suit a few thousand
people on a small machine; see [large servers](operating.md#large-servers)
before raising them.

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `connections_per_account` | `20` | 1 to 1,000 | Connections one account may have at once: its devices and apps. |
| `rooms_per_connection` | `500` | 1 to 100,000 | Conversations one connection may have open at once. |
| `send_queue_mb` | `8` | 1 to 1,024 | Megabytes that may wait to go out to one slow client before it is disconnected. No more than `total_send_queue_mb`. |
| `total_send_queue_mb` | `256` | 1 to 1,048,576 | Megabytes that may wait to go out to all clients together. Keep it well under the service's `MemoryMax`. |
| `database_connections` | `8` | 1 to 256 | Database connections. SQLite writes one at a time; reads go in parallel. |
| `quic_waiting` | `256` | 1 to 1,048,576 | QUIC connections that have not logged in yet, from everywhere together. |
| `quic_waiting_per_address` | `16` | 1 to 1,048,576 | The same, from one address (an IPv6 /64 counts as one). |
| `pushes_at_once` | `32` | 1 to 100,000 | Push notifications being sent at once. |
| `pushes_per_second_per_service` | `10` | 1 to 1,000,000 | Push notifications a second to one push service host, after a burst of `push_burst`. |
| `push_burst` | `100` | 1 to 1,000,000 | The burst allowed before that rate applies. |

## Environment variables

| Variable | Effect |
|----------|--------|
| `HEIMDALL_CONFIG` | The config file, as `--config`. |
| `RUST_LOG` | The log filter, overriding `[logging] level`. |
| `HEIMDALL_ALLOW_ROOT` | Set to `1` to let the server and its commands run as root, for containers. |
| `HEIMDALL_DEFAULT_CONFIG` | At build time only: the config file read when none is named. |

## A complete example

Users addressed as `kim@example.org`, the server on
`heimdall.example.org`, with a Let's Encrypt certificate for QUIC:

```toml
[server]
domain = "example.org"
bind = "127.0.0.1:7373"
websocket_url = "wss://heimdall.example.org/ws"
motd = "Welcome to example.org. Be kind."

[database]
path = "/var/lib/heimdall/heimdall.db"

[talk]
max_seconds = 60

[quic]
enabled = true
bind = "[::]:7373"
cert = "/etc/heimdall/tls/fullchain.pem"
key = "/etc/heimdall/tls/privkey.pem"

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

[web]
enabled = true

[logging]
level = "info"
format = "text"
addresses = "failures"
```
