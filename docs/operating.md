# Operating a server

Day-to-day running of a Heimdall server: logs, crashes, stopping and
restarting, backups, upgrades, stored history, announcements, channels,
limits and sizing.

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

What each level holds:

| Level | What is logged |
|-------|----------------|
| `error` | Failures of the server itself: the database, a panic. |
| `warn` | Also failed logins and what the server turned away or could not do. |
| `info` (the default) | Also startup and its settings, logins, sign-ups, new accounts, that an admin request was carried out or refused, password and two-step verification changes, and stopping. No line at this level or above names an account. |
| `debug` | Also which account each of those lines was about, what an admin request did, when each person starts and stops talking, and dropped frames. Use it to find a bug, then go back to `info`: logs outlive what the server otherwise remembers of who did what. |
| `trace` | Also the detail of the libraries underneath (the database, QUIC, HTTP). Very large. |

One line is the exception to "no account at `info`": if two accounts'
names turn out to be the same under the name rules when the database is
updated, a warning names them, because you have to remove one.

No level logs what is said, who is in which room, what a report says or
whom it names, keys, passwords, tokens or login links.

To keep a record of what the server's staff did without turning on `debug`
everywhere, give that part its own level:
`level = "info,heimdall_server::admin=debug"`.

Each connection's lines carry a short random id, as `conn{id=7f3a}`, so
one connection can be followed through the log. The id is made up for the
connection and says nothing about the account.

To change the level without a restart, edit `[logging] level` and run:

```sh
sudo systemctl reload heimdall
```

That sends SIGHUP: the server reads the level again and logs "log level
read again". Nothing else in the config is read again. It does nothing if
`RUST_LOG` is set, which always wins. On other systems than Linux, restart
the server instead.

Which lines carry the client's IP address is set by `[logging] addresses`:
only failed logins by default (for tools such as fail2ban), every login,
sign-up and failure with `"all"`, or none with `"none"`. The sample nginx
site keeps no access log for the WebSocket, so nginx does not record
everyone's address either.

The `heimdall-server` commands other than `serve` print only warnings and
their own results.

## Crashes

If something in the server panics, the log gets the message, the place in
the code and a backtrace. With `[logging] directory` set, the same is
written at once to `crash-DATE-TIME.txt` in that folder, such as
`crash-2026-12-10-142501.txt`. A crash file holds only the panic's text
and code locations: no account, address, key or message. Send it with a
bug report.

A panic while serving one connection ends only that connection; its lines
carry the connection's id. A crash that ends the whole server is restarted
by systemd, as is one that hangs: the service pings systemd's watchdog,
and 30 seconds without a ping count as a crash.

## Stopping and restarting

`systemctl stop heimdall` and `systemctl restart heimdall` (SIGTERM), and
Ctrl+C in a terminal, stop the server gracefully:

1. It takes no new connections.
2. It tells every connected app that it is restarting and about how long
   that takes: `[server] restart_seconds`, 10 by default.
3. Anyone talking is stopped as if they had let go, and what they said
   so far is kept like any other voice message.
4. Each connection is closed once it has taken what was queued for it
   (a WebSocket with close code 1001, going away). The server waits at
   most 5 seconds for this.
5. It closes the database, writes out the log and exits with status 0.

The apps keep their sessions: they say "Connection lost. Reconnecting.",
wait the time the server gave, then log in again by themselves with the
device's saved login and say "Reconnected." People need not do anything.
If the server stays down, the apps keep trying, at most every 30 seconds.

### Restarting with a warning

To give people time to finish what they are saying, plan the restart
ahead instead:

```sh
sudo -u heimdall heimdall-server server restart --in 5m --reason "Updating."
```

`--in` takes `5m`, `1h30m`, `90s` or `2 hours`; a bare number is
minutes. It can be from 10 seconds to a week ahead. The reason is
optional, and like announcements it comes from the server, not end-to-end
encrypted.

- Everyone logged in hears it within 15 seconds ("The server restarts
  in 5 minutes: Updating."), again ten minutes, one minute and ten seconds
  before, and anyone logging in meanwhile hears it at login.
- When the time comes, the server stops as above, then ends with status
  75. The systemd unit starts it again on that status
  (`RestartForceExitStatus=75`), and does not count it as a failure. A
  new version installed meanwhile is the one that starts.
- Without systemd, whatever runs the server must start it again when it
  ends with 75.
- `heimdall-server server restart` alone says what is planned;
  `--cancel` calls it off, and everyone hears that too.
- Server admins can do the same from the apps (`server restart 5m
  Updating.` and `server restart off` in the terminal apps, or the
  desktop app's Administration menu).
- The plan is kept in the database: a server that was down when its time
  came forgets it on starting, as the restart it asked for has happened.

An older systemd unit lacks the two lines for status 75: it still
restarts the server, but counts the planned restart as a failure. The
packages install the new unit; a unit copied by hand needs
`RestartForceExitStatus=75` and `SuccessExitStatus=75` under
`[Service]`, then `sudo systemctl daemon-reload`.

A server that is killed outright (SIGKILL, a power cut) tells nobody; the
apps notice the connection is gone and reconnect the same way. The
database is not harmed: at most the last moment's changes are lost.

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
  and invite codes, authenticator app secrets and hashed backup codes,
  passkeys.
- The encrypted data of people's accounts: their saved lists, inboxes,
  key backups, profiles (display name and status message),
  published keys and device certificates, which the server cannot open.
- Channels: names of public ones, signed rules and staff lists, bans, and
  the groups' encrypted state; stored text and voice messages, encrypted;
  who created each, which accounts opened each in the last 30 days, and
  who the server's moderators blocked from each.
- Blocked channel names, and the reports people sent the moderators until
  one dismisses them.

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
2. Back up the database (above), or rely on the copy the server makes
   itself (below).
3. Install the new version (`makepkg -si` again, `scripts/install.sh`
   again, or the new program by hand).
4. See what the update will do to the database:
   `sudo -u heimdall heimdall-server server status`.
5. Plan the restart: `sudo -u heimdall heimdall-server server restart
   --in 5m --reason "Updating."` Everyone hears it now and as it comes
   closer, and the server restarts on the new version by itself (see
   [restarting with a warning](#restarting-with-a-warning)). Or, to
   restart at once, `sudo systemctl restart heimdall`. Either way the
   apps reconnect by themselves.

The database schema is updated by the program itself: its migrations are
built in, and each runs once, in order, the first time the new program
opens the database (the server starting, or any `heimdall-server` command
that opens it). There is no going back: an older program refuses a
database a newer one has updated, with an error asking whether the server
is older than the database. To downgrade, restore a copy made before the
upgrade.

### The copy made before a database update

Before it runs migrations on a database that already holds something,
the server copies the database beside it, as
`heimdall.db.before-NUMBER`, where NUMBER is the first migration about to
run: `/var/lib/heimdall/heimdall.db.before-0016`, say. The copy is one
whole file, made with SQLite's `VACUUM INTO`, so it is consistent even
while the server runs. Only the last three copies are kept; older ones
are deleted. If the copy cannot be made (a full disk), the update does
not start.

A copy holds everything the database does and is as secret: keep it as
private as the database, and delete copies you no longer need. To go
back, stop the server, install the older version, and put the copy in
the database's place (removing `heimdall.db-wal` and `heimdall.db-shm`).

`[database] backup_before_migrate = false` turns the copies off, for
those with their own backups.

### Seeing and running an update's migrations

```sh
sudo -u heimdall heimdall-server server status
```

shows the program's version, the config file and database it uses, the
migrations waiting to run, where the copy would go, and the copies kept
from earlier updates. It changes nothing, and works while the server
runs.

```sh
sudo -u heimdall heimdall-server server migrate
```

runs the waiting migrations without starting the server, and says which
ran and where the copy is. Use it to update in two steps: stop the
server, migrate, look, start.

The apps check the protocol version in the discovery document and refuse
a server whose version is not theirs, saying which needs updating.

## Stored history

The server keeps conversations' text and voice messages for members who
were offline, encrypted: it stores the bytes but cannot read or
play them, and does not store who sent each one. It also keeps admins'
announcements for people who were not logged in.

### How much is kept

Each conversation's history is limited at four levels. Each level can only
keep less than the one above, down to nothing:

1. **The server**, in `[history]`: by default 30 days and 10,000 messages,
   and 24 hours and 50 voice messages, per conversation, with at most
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

- Voice messages shorter than half a second.
- Of a longer voice message, anything past the first 640 KiB of sound (several
  minutes of speech): the rest goes only to those listening live.
- Anything for a conversation that has no encrypted group on the server
  yet.
- What one account sends past 64 MiB an hour (after a burst of 16 MiB):
  it still reaches whoever is there, but is not stored.

### When it is deleted

- When it is older or more than the limits allow; the server checks every
  minute.
- When a member deletes their own message for everyone, or a channel's
  staff delete one.
- When a contact conversation is closed.
- When whoever runs the server deletes a channel or purges a room from
  the command line, or the server's staff delete a channel (below).
- When a channel moves to a new room (it gets a new key): the old room's
  history and welcome message are deleted, and members encrypt the welcome
  message again in the new room.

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
| `channel delete NAME` | Takes a public channel out of the directory, deletes its conversation and stored history, and forgets the rooms it moved away from. Those in it are removed from the conversation; a channel created later with the name starts a new one. |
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
| Anything sent | 600 messages a minute per account, from all its connections together; audio, 75 frames a second after a burst of 100, also per account. |
| Logging in and signing up | 10 tries a minute per address (an IPv6 /64), and 30 per IPv6 /48. After 10 wrong passwords for one name from one address (an IPv6 /64) within 15 minutes, that name cannot log in with a password from there until the 15 minutes are over. From everywhere together, a name may be tried 20 times, then once every 30 seconds: guesses spread over many addresses come slowly, but nobody can lock someone else out. Addresses the name logged in from in the last 30 days are not slowed; saved logins on devices keep working. A login counts when it starts and is taken back when it turns out right. Second-factor codes count toward the same limits, and three wrong ones end a login. Names longer than any account's are refused before anything is counted. |
| Contact requests and channel invites | From one account to one other: 20, then 6 a minute. In all: 100, then 60 a minute. |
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
