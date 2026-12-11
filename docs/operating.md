# Operating a server

Day-to-day running of a Heimdall server: logs, backups, upgrades, stored
history, announcements, channels, limits and sizing.

## Logs

Logs go to standard error, which systemd sends to the journal:

```sh
journalctl -u heimdall -f
```

Set `[logging] directory` to also keep a file per day, `heimdall.log.`
followed by the date; the last 14 are kept. Under the service, use
`/var/log/heimdall`, the only log folder it may write to. Set
`format = "json"` for machine-readable lines. The level comes from
`[logging] level` (`info` by default) unless `RUST_LOG` is set. See
[configuration](configuration.md#logging).

At `info` the log has startup and its settings, logins and failed logins,
sign-ups, new accounts, admin actions, and failures. `debug` adds more
detail for finding bugs. Nothing about rooms, who is in them or what is
said is logged.

Which lines carry the client's IP address is set by `[logging] addresses`:
only failed logins by default (for tools such as fail2ban), every login,
sign-up and failure with `"all"`, or none with `"none"`. The sample nginx
site keeps no access log for the WebSocket, so nginx does not record
everyone's address either.

The `heimdall-server` commands other than `serve` print only warnings and
their own results.

## Backups

Everything the server keeps is in one SQLite database,
`/var/lib/heimdall/heimdall.db` on a packaged install, in WAL mode, so
beside it there are usually `heimdall.db-wal` and `heimdall.db-shm`. Back
up the config, `/etc/heimdall/heimdall.toml`, too.

To back up, either stop the server and copy the database with its `-wal`
and `-shm` files:

```sh
sudo systemctl stop heimdall
sudo cp -a /var/lib/heimdall/heimdall.db* /root/heimdall-backup/
sudo systemctl start heimdall
```

or, with the `sqlite3` tool installed, take a consistent copy while it
runs:

```sh
sudo -u heimdall sqlite3 /var/lib/heimdall/heimdall.db ".backup '/var/lib/heimdall/backup.db'"
```

and move that copy off the machine, kept as private as the server.

### What is in the database, and what must stay secret

The database holds what the server cannot do without, including secrets
of its own:

- **The server's OPAQUE key.** No password works without it: restoring a
  database without it means every account must have its password set
  again. `heimdall-server config check` shows its fingerprint, so you can
  tell whether a backup has the same key. Someone with this key and the
  accounts' records could try to guess passwords offline, so keep backups
  as private as the server.
- **The VAPID key** that signs push notifications.
- **The server's own QUIC certificate and key**, if you did not give it a
  Let's Encrypt certificate.
- Accounts, their OPAQUE records, hashes of device tokens, web sessions
  and invitation codes, second-factor secrets and hashed backup codes,
  passkeys.
- The sealed data of people's accounts: their vaults, inboxes, sealed
  recovery copies, sealed profiles (display name and status message),
  published keys and device certificates, which the server cannot open.
- Channels: names of public ones, signed rules and admin lists, bans, and
  the groups' sealed state; stored messages and voice turns, sealed.

Treat the database, its backups and the Let's Encrypt private key as
secrets: readable by root and the `heimdall` user only, and encrypted if
they leave the machine. The config file holds no secrets of its own.

Tokens are kept hashed, so a copy of the database does not let anyone log
in as someone. If you think someone had the running server itself, end
every login with `heimdall-server user logout --everyone --everywhere`
(see [account commands](accounts.md#account-commands)).

The database uses SQLite's secure delete, so what is deleted is
overwritten, and the server hands freed space back to the file system
every minute. Old backups still hold what was in the database then:
delete them on a schedule that matches your stored-history settings.

## Upgrading

1. Read the changelog (`CHANGELOG.md`). Heimdall is very experimental:
   an update can change the protocol, so apps and server need updating
   together, and can mean people set their passwords again or link their
   devices again.
2. Back up the database (above).
3. Install the new version (`makepkg -si` again, `scripts/install.sh`
   again, or the new program by hand).
4. Restart: `sudo systemctl restart heimdall`.

The database schema is updated by the program itself: its migrations are
built in, and each runs once, in order, the first time the new program
opens the database (the server starting, or any `heimdall-server` command
that opens it). There is no going back: an older program refuses a
database a newer one has updated, with an error asking whether the server
is older than the database. To downgrade, restore the backup made before
the upgrade.

The apps check the protocol version in the discovery document and refuse
a server whose version is not theirs, saying which needs updating.

## Stored history

The server keeps conversations' text messages and recorded voice turns
for members who were away, sealed: it stores the bytes but cannot read or
play them, and does not store who sent each one. It also keeps admins'
announcements for those who were not logged in.

### How much is kept

Each conversation's history is limited at four levels. Each level can only
keep less than the one above, down to nothing:

1. **The server**, in `[history]`: by default 30 days and 10,000 messages,
   and 24 hours and 50 voice turns, per conversation, with at most
   1,024 MB of voice and 1,024 MB of text in all; past those the oldest go
   first. See [configuration](configuration.md#history).
2. **The conversation.** A channel's admins set it in the channel's signed
   rules. In a contact conversation each of the two people chooses, and
   the shorter choice counts for both.
3. **The person.** Each person can ask their server to give them less of
   the stored history than the conversation keeps.
4. **The device.** Each device keeps its own history; that is the apps'
   business, not the server's.

Setting the server's `text_days` and `voice_hours` to zero makes it live
only: nothing is stored.

### What is not kept

- Voice turns shorter than half a second.
- Of a longer turn, anything past the first 640 KiB of sound (several
  minutes of speech): the rest goes only to those listening live.
- Anything for a conversation that has no encrypted group on the server
  yet.
- What one account sends past 64 MiB an hour (after a burst of 16 MiB):
  it still reaches whoever is there, but is not stored.

### When it is deleted

- When it is older or more than the limits allow; the server checks every
  minute.
- When a member deletes their own message for everyone, or a channel
  admin removes one.
- When a contact conversation is closed.
- When an operator deletes a channel or purges a room (below).
- When a channel moves to a new room: the old room's history and welcome
  message are deleted, and members seal the welcome message again in the
  new room.

## Announcements and the message of the day

Announcements go from the server's admins to every user. They come from
the server, not from a person in a conversation, so they are not
end-to-end encrypted. Each is at most 2,000 characters.

```sh
heimdall-server announce "Maintenance tonight from 22:00."
```

Users who are logged in hear it within a minute; the others when they next
log in, for `[announcements] keep_days` (7 by default).

The message of the day is sent at login: what the server is for, its
rules, who runs it. The apps show it at login only when it has changed
since that device last showed it, and at once when it changes; people can
ask their app to read it again. It comes from `[server] motd` or `motd_file` in the
config, and admins can change it while the server runs:

```sh
heimdall-server motd
heimdall-server motd "Welcome to example.org. Be kind."
heimdall-server motd --clear
heimdall-server motd --reset
```

With no text, `motd` shows the current one. `--clear` leaves no message
of the day; `--reset` goes back to the one in the config. A running server
picks up a change within a minute.

Admins can also send announcements and set the message of the day on the
`/admin` web page, and from the apps (`server announce TEXT` and
`server motd TEXT` or `server motd off` in the terminal clients, and the
desktop app's Admin menu).

## Channels and rooms

The server knows public channels by name. Invite-only channels have no
name on the server, only a room id.

| Command | What it does |
|---------|--------------|
| `channel list` | Lists public channels' names, and how many invite-only channels there are. |
| `channel delete NAME` | Takes a public channel out of the directory, deletes its conversation and stored history, and forgets the rooms it moved away from. Those in it are put out of the conversation; a channel made later with the name starts a new one. |
| `channel reset NAME` | Starts a broken or taken-over channel's conversation over with a fresh group. Members join the new one the next time they connect. |
| `channel reset-room ROOM` | The same by room id, for an invite-only channel. |
| `channel purge NAME` | Deletes a channel's stored history and welcome message. |
| `room purge ROOM` | Deletes any room's stored history and welcome message, by room id. For a room a channel moved away from, it forgets the room altogether. |

An invite-only channel cannot be taken off the server with `channel
delete`, which needs a name; `channel reset-room` and `room purge` work on
it by room id.

## Limits

So that one account, or a flood of connections, cannot take the server
down for everyone, it keeps limits. All are counted in memory only, record
nothing about who did what, and start over when the server restarts. The
ones that depend on the server's size are in
[`[limits]`](configuration.md#limits); the rest are fixed.

| What | Limit |
|------|-------|
| Waiting to go out | 8 MiB to one connection and 256 MiB to all together. A connection past its share, or the one with the most waiting when the total runs out, is closed at once; its app reconnects and catches up. |
| New QUIC connections | A Retry first; at most 16 not yet logged in per address and 256 in all; 15 seconds to log in. |
| Connections | 20 per account; 500 open conversations per connection. |
| Logging in and signing up | 10 tries a minute per address (an IPv6 /64), and 30 per IPv6 /48. After 10 wrong passwords for one name within 15 minutes, that name cannot log in with a password, from anywhere, until the 15 minutes are over; saved logins on devices keep working. A login counts when it starts and is taken back when it turns out right. Second-factor codes count toward the same limit, and three wrong ones end a login. |
| Notes for someone's inbox (contact requests, invitations) | From one account to one other: 20, then 6 a minute. In all: 100, then 60 a minute. |
| Messages | 30 a minute per account. |
| Nudges | One every 5 seconds per account, and one a minute to a channel. |
| History requests | 120 a minute, in bursts of up to 600. One answer holds at most 200 items and 512 KiB, and says if more follow. |
| Removing stored items, changing a history setting | 60 a minute, in bursts of up to 300. |
| Stored history | 64 MiB an hour per account, in bursts of up to 16 MiB; past that, nothing more is stored. |
| Group changes (MLS commits) | 30 a minute per account; each room keeps its last 64 commits. |
| Push | Watches last 30 days unless renewed; 600 an hour per account; 32 pushes at once, and 10 a second to one push host after a burst of 100. Endpoints must be `https` on public addresses. |

## What a server needs

The defaults suit a few thousand people on a small machine: 2 cores and
2 GB of memory. What grows with a server:

- **Bandwidth, mostly.** Audio is about 60 kbit/s for each person
  listening to someone talk, with all overheads. The server sends each
  listener their own copy, so one person talking in a channel of 500 sends
  about 30 Mbit/s. Outgoing bandwidth is usually the first limit to hit;
  CPU and memory barely move with audio.
- **Memory.** Each connection costs little while it keeps up; what can
  grow is what waits to go out to slow clients, which
  `total_send_queue_mb` caps. Keep that well under the service's memory
  limit (`MemoryMax`, 1 GiB as shipped).
- **Logins.** The slow part of checking a password (Argon2id) runs on the
  person's device: an OPAQUE login costs the server a few elliptic-curve
  operations.
- **Open files.** One per connection; the service allows 65,536.
- **Disk.** Stored history, up to `voice_total_mb` plus `text_total_mb`,
  plus accounts and groups. Put the database on an SSD. It writes on
  logins, contact and channel changes, group changes and stored history,
  never for live audio.

### Large servers

For tens of thousands of people, on 8 cores and 8 GB:

```toml
[limits]
total_send_queue_mb = 2048
database_connections = 16
quic_waiting = 4096
pushes_at_once = 256
pushes_per_second_per_service = 200
push_burst = 2000
```

and in the service, with `sudo systemctl edit heimdall`:

```ini
[Service]
MemoryMax=6G
TasksMax=4096
LimitNOFILE=262144
```

The push limits matter most when one push service (such as the one most
Android phones use) carries most of the server's notifications: a big
channel going live sends one push per watching phone.
