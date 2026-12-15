# Operating a server

The day-to-day running of a Hermod server: its commands, logs,
crashes, stopping and restarting, backups, upgrades, stored history,
announcements, channels, federation, limits and what a server needs.

## Every command

`hermod-server` with no command, or `hermod-server serve`, starts the
server. Every command takes `--config PATH` (see
[which file is read](configuration.md#which-file-is-read)), and
`hermod-server --version` shows the version and the build it came from.
The other commands work whether the server is running or not. Run them as
the server's own user, `sudo -u hermod hermod-server ...`; see
[the hermod user](install.md#the-hermod-user-and-where-files-go).
`hermod-server help COMMAND` shows each command's own help.

- `serve`: start the server.
- `server status`: this program's version, its config and database, and
  the database updates it would make. Changes nothing. See
  [seeing and running an update's migrations](#seeing-and-running-an-updates-migrations).
- `server migrate`: make those database updates now, without starting the
  server.
- `server restart --in WAIT [--reason TEXT]`, `server restart --cancel`
  and `server restart`: schedule a restart, cancel it, or say what is
  scheduled. See [restarting with a warning](#restarting-with-a-warning).
- `config init --domain DOMAIN [--force] [--federation]` and
  `config check`: write and check the config file. See
  [Configuration](configuration.md#making-and-checking-it).
- `user add`, `user passwd`, `user list`, `user make-owner`,
  `user remove-owner`, `user make-admin`, `user remove-admin`,
  `user make-moderator`, `user remove-moderator`, `user disable`,
  `user enable`, `user warn`, `user suspend`, `user unsuspend`,
  `user restrict`, `user unrestrict`, `user local`, `user federated`,
  `user channels`, `user delete`,
  `user second-factor-off` and `user logout`: accounts and server
  roles. See [account commands](accounts.md#account-commands).
- `signups list`, `signups close`, `signups require-approval`,
  `signups open`, `signups approve NAME` and `signups reject NAME`: see
  [sign-ups](accounts.md#sign-ups).
- `bots list`, `bots approve NAME` and `bots reject NAME`: see
  [bots](accounts.md#bots).
- `invite create [--uses N] [--days N]`, `invite list` and
  `invite revoke ID`: see [server invites](accounts.md#server-invites).
- `announce TEXT`: send an announcement to everyone. See
  [announcements](#announcements-and-the-message-of-the-day).
- `motd [TEXT]`, `motd --clear` and `motd --reset`: show or set the
  message of the day.
- `channel list`, `channel delete NAME`, `channel reset NAME`,
  `channel reset-room ROOM` and `channel purge NAME`: see
  [channels and rooms](#channels-and-rooms).
- `channel block NAME ACCOUNT` and `channel unblock NAME ACCOUNT`: see
  [blocking an account from one channel](#blocking-an-account-from-one-channel).
- `channel suspend NAME` and `channel unsuspend NAME`: see
  [suspending a channel](#suspending-a-channel).
- `channel unlist NAME`: see
  [the public list](#the-public-list).
- `channel max-members NAME N` and `channel max-members NAME default`:
  see [a channel's own member limit](#a-channels-own-member-limit).
- `channel link list ROOM`, `channel link revoke ROOM ID` and
  `channel link revoke-all ROOM`: see
  [invite links to an invite-only channel](#invite-links-to-an-invite-only-channel).
- `channel servers NAME`, `channel allow-server NAME DOMAIN`,
  `channel remove-server NAME DOMAIN` and `channel any-server NAME`:
  see [which servers a channel takes people from](#which-servers-a-channel-takes-people-from).
- `room purge ROOM`: delete a room's stored history.
- `federation list`, `federation block DOMAIN`, `federation allow DOMAIN`,
  `federation unblock DOMAIN`, `federation block-account ADDRESS`,
  `federation unblock-account ADDRESS`, `federation forget DOMAIN`,
  `federation rotate-key`, `federation revoke-key ID` and
  `federation ping DOMAIN`: see [federation](#federation).
- `federation pair create`, `federation pair use`,
  `federation pair list` and `federation pair revoke ID`: see
  [pairing with another server](#pairing-with-another-server).
- `report list`, `report show ID`, `report resolve ID OUTCOME`,
  `report forward ID`, `report delete ID`, `audit list`,
  `user no-reports NAME` and `user reports-ok NAME`: see
  [reports](accounts.md#reports).

Apart from `serve`, the commands print only warnings and their own
results.

## Logs

Logs go to standard error, which systemd sends to the journal:

```sh
journalctl -u hermod -f
```

Set `[logging] directory` to also keep a file per day there, named
`hermod.log.` and the date; the last 14 are kept. Under the service, use
`/var/log/hermod`, the only log folder it may write to. Set
`format = "json"` for lines a program reads. The level is
`[logging] level`, `info` to start with, unless `RUST_LOG` is set. See
[`[logging]`](configuration.md#logging).

What each level holds:

- `error`: failures of the server itself, such as the database, and
  panics.
- `warn`: also failed logins, and what the server turned away or could
  not do.
- `info` (to start with): also starting, with the domain, database and
  talk time limit, and stopping; logins and sign-ups; new accounts; that a
  staff request was carried out or refused; and password and two-step
  verification changes. No line at this level or above names an account.
- `debug`: also which account each of those lines was about, what a staff
  request did, when each person starts and stops talking, and dropped
  audio. Use it to find a bug, then go back to `info`: logs outlast what
  the server otherwise remembers about who did what.

  One `debug` line can be turned on alone, to see how long the server
  holds sound: set `RUST_LOG=info,hermod_server::voice_timing=debug`.
  When a talk in a conversation ends, the server then writes "a talk's
  sound, from read to handed on" with the talk's stream number, how
  many packets it passed on (`packets`) and dropped for being more than
  the highest voice quality sends (`dropped`), their sealed size
  (`bytes`), the time from reading a packet off the talker's connection
  to handing it to every listener's connection, as the mean and the
  longest in microseconds (`mean_us`, `longest_us`), and the longest
  wait between two packets from the talker in milliseconds
  (`longest_gap_ms`). The line names no account and no conversation.
  The time a packet then waits to be written to each listener's
  connection is not in it.
- `trace`: also the detail of the libraries underneath (the database,
  QUIC, HTTP). Very large. The WebSocket library stays at `info` whatever
  the level, since its trace lines would hold whole messages.

No level logs what is said, who is in which room, what a report says or
whom it names, keys, passwords, tokens or login links.

To keep a record of what the server's staff did without turning on
`debug` everywhere, give that part of the server its own level:
`level = "info,hermod_server::admin=debug"`.

Each connection's lines carry a short random id, as `conn{id=7f3a}`, so
one connection can be followed through the log. The id is made up for the
connection and says nothing about the account.

To change the level without a restart, edit `[logging] level` and run:

```sh
sudo systemctl reload hermod
```

That sends SIGHUP: the server reads the level again and logs "log level
read again". Nothing else in the config is read again. With `RUST_LOG`
set, which always counts instead, it logs "asked to read the log level
again, but RUST_LOG is set and wins". On systems other than Linux, restart
the server instead.

Which lines carry the client's IP address is set by
`[logging] addresses`: failed logins only to start with, for tools that
ban addresses; every login, sign-up and failure with `"all"`; or none with
`"none"`. The sample nginx site keeps no access log for the WebSocket, so
nginx does not record everyone's address either.

## Crashes

If something in the server panics, the log gets a line starting `panic:`
with the message, the place in the code and a backtrace. With
`[logging] directory` set, the same is written at once to
`crash-DATE-TIME.txt` in that folder, such as
`crash-2026-12-10-142501.txt`. A crash file holds the panic's message,
the place in the code, the thread, the server's version and system, and
the backtrace: no account, address, key or message. Add it to a bug
report.

A panic while serving one connection ends only that connection; its lines
carry the connection's id. A crash that ends the whole server is restarted
by systemd, and so is a hang: the service pings systemd's watchdog, and 30
seconds without a ping counts as a crash.

## Stopping and restarting

`systemctl stop hermod` and `systemctl restart hermod` (SIGTERM), and
Ctrl+C in a terminal, stop the server gracefully:

1. It takes no new connections.
2. It tells every connected app that it is restarting and about how long
   that takes: `[server] restart_seconds`, 10 to start with.
3. Anyone talking is stopped as if they had let go, and what they said so
   far is kept like any other voice message.
4. Each connection is closed once it has taken what was waiting for it,
   a WebSocket with close code 1001, going away. The server waits at most
   5 seconds for this.
5. It closes the database, writes out the log, logs "stopped" and ends
   with status 0.

The apps keep their sessions: they say "Connection lost. Reconnecting.",
wait the time the server gave, then log in again by themselves with the
device's saved login, and say "Reconnected." Nobody needs to do anything.
If the server stays down, the apps keep trying.

### Restarting with a warning

To give people time to finish what they are saying, schedule the restart
ahead:

```sh
sudo -u hermod hermod-server server restart --in 5m --reason "Updating."
```

`--in` takes `5m`, `1h30m`, `90s` or `2 hours`; a bare number is
minutes. It can be from 10 seconds to 7 days ahead. `--reason` is
optional, at most 200 characters, and like announcements it comes from
the server, not end-to-end encrypted. The command answers "The server
restarts in 5 minutes. A running server tells everyone within 15 seconds,
and again ten minutes, one minute and ten seconds before."

- Everyone logged in hears it within 15 seconds, as "The server restarts
  in 5 minutes: Updating.", and again ten minutes, one minute and ten
  seconds before. Anyone logging in meanwhile hears it at login.
- When the time comes, the server stops as above, says "Stopped for the
  scheduled restart. Start the server again (systemd does that by
  itself).", and ends with status 75. The systemd unit starts it again on
  that status (`RestartForceExitStatus=75`) and does not count it as a
  failure (`SuccessExitStatus=75`). A new version installed meanwhile is
  the one that starts.
- Without systemd, whatever runs the server must start it again when it
  ends with status 75.
- `hermod-server server restart` alone says what is scheduled, or "No
  restart is scheduled."
- `hermod-server server restart --cancel` calls it off, and everyone
  hears that too.
- Owners can do the same from the apps.
- The plan is kept in the database. A server that was down when its time
  came forgets it on starting, since the restart it asked for has
  happened.

An older copy of the systemd unit lacks the two lines for status 75: it
still restarts the server, but counts the scheduled restart as a failure.
The package and the install script install the new unit. A unit copied by
hand needs `RestartForceExitStatus=75` and `SuccessExitStatus=75` under
`[Service]`, then `sudo systemctl daemon-reload`.

A server that is killed outright (SIGKILL, or a power cut) tells nobody.
The apps notice the connection is gone and reconnect the same way. The
database is not harmed: at most the last moment's changes are lost.

## Backups

Everything the server keeps is in one SQLite database,
`/var/lib/hermod/hermod.db` on a packaged install. It is in WAL mode,
so beside it there are usually `hermod.db-wal` and `hermod.db-shm`.
Back up the config, `/etc/hermod/hermod.toml`, too.

To back up, either stop the server and copy the database with its `-wal`
and `-shm` files:

```sh
sudo systemctl stop hermod
sudo cp -a /var/lib/hermod/hermod.db* /root/hermod-backup/
sudo systemctl start hermod
```

or, with the `sqlite3` tool installed, make a consistent copy while it
runs:

```sh
sudo -u hermod sqlite3 /var/lib/hermod/hermod.db ".backup '/var/lib/hermod/backup.db'"
```

Then move that copy off the machine, kept as private as the server.

### Putting a copy back, with federation on

A server that hosts conversations numbers what it sends to the other
servers in them. Each of those servers takes a number once, and drops
what comes under a number it has passed.

- The server numbers from the time it starts, in microseconds. A
  database that was put back from a copy, or made anew, therefore
  numbers past everything it sent before. You do not have to do
  anything.
- This relies on the clock. If the clock was also behind when the
  server started, another server may have passed the new numbers. So
  before your server sends another server anything after it starts, it
  asks what that server has. What waits under a number that server has
  passed, and was not sent before, it numbers anew and sends. It
  deletes as delivered only what it did send. The log then has "another server had
  deliveries numbered past this server's: what waits for it was
  numbered anew" with that server's domain as `peer`.
- A server that says it has numbers from more than a day in the future
  is not believed. What waits for it stays, and the log has "noting
  what another server has" with the reason.

What was said in a conversation after the copy was made is not in the
copy. Your server no longer has it; the other servers and the apps keep
what they already have.

### Putting a copy back: the key log

The server keeps a key log: every key and device list its accounts
publish is added to it, and never taken out. The apps check every
account's keys against the log of its server, and remember how far
each log has come. A copy of the database has the log as it was when
the copy was made, so putting back any copy older than the newest log
the apps have seen makes the log go back, or grow again with other
entries. That is what a server showing false keys would look like.

Every app that saw the newer log then says once:

> example.org's key log changed its past. Its owners may have restored
> a backup, or it may be showing false keys. Keys you checked before
> are kept.

The apps carry on with the log as it is now. People whose apps were
shown two different logs, one before the copy was put back and one
after, may also be told that the server showed them different key logs,
and have messages to a conversation held until their app starts again.

So:

- Back up often, and put back the newest copy you have.
- If you do put back an older copy, tell the server's users before they
  hear it from their apps, and why.
- Never run two servers from copies of one database at once: that makes
  two logs under one name.

### What is in the database, and what must stay secret

The database holds what the server cannot do without, including secrets
of its own:

- **The server's OPAQUE key.** No password works without it: restoring a
  database without it means every account's password must be set again.
  `hermod-server config check` shows its fingerprint, so you can tell
  whether a backup has the same key. Someone with this key and the
  accounts' records could try to guess passwords offline, so keep backups
  as private as the server.
- **The VAPID key** that signs push notifications.
- **The key log and its VRF key.** The log of every key and device
  list the server's accounts published, and the key that makes the tags
  under which they are logged. A database without them starts a new
  log, and every app that saw the old one says the log went back; see
  [putting a copy back: the key log](#putting-a-copy-back-the-key-log). Someone with the VRF key could
  tell which entries are whose.
- **The federation signing keys**, when federation is on. Someone with
  one could send other servers requests in your server's name. If a copy
  of the database may have leaked, revoke the key in use; see
  [signing keys](#signing-keys).
- **The server's own QUIC certificate and key**, if you did not give it a
  Let's Encrypt certificate.
- Accounts, their OPAQUE records, hashes of device tokens, web logins and
  invite codes, authenticator app secrets and hashed backup codes, and
  passkeys.
- The encrypted data of people's accounts, which the server cannot open:
  their saved lists, inboxes, key backups, profiles (display name and
  status message), published keys and device certificates.
- Channels: the names of public ones, signed rules and staff lists, bans,
  and the groups' encrypted state; stored text and voice messages,
  encrypted; who created each channel, which accounts opened each in the
  last 30 days, whom the server's Moderators blocked from each, and
  the servers you let into each with `channel allow-server`.
- The public list: for each invite-only channel on it, the name and
  description its Owner wrote, who listed it and when. And the requests
  to join each: the asker's address, when they asked and, for 24 hours
  after, when it was answered.
- The server's settings as Owners set them, the message of the day as
  Admins set it, and announcements waiting to be delivered.
- Blocked channel names.
- The reports people sent the Admins, readable: whom or what each is
  about, what happened, the note, the items the reporter chose as plain
  text, and their recordings as plain audio. Then, for longer, a summary
  of each without what it held, and the record of what the staff did
  with reports. See [how long reports are kept](accounts.md#how-long-reports-are-kept).
- What the staff did to accounts: until when each suspended account is
  suspended and the reason given, which accounts are kept out of public
  channels, the addresses of other servers' accounts that are kept out
  of yours, and each warning until one of its person's apps has it,
  readable. See
  [warnings, suspensions and public channels](accounts.md#warnings-suspensions-and-public-channels).
- With federation on: the servers yours has talked to, each with its
  discovery document, when it was first and last seen and this hour's
  request counts, and the domains you allowed or blocked from the command
  line.
- With federation on: what other servers published of the accounts your
  people looked up there, which is each account's public keys, device
  certificates, signed device list and encrypted profile. Not who looked.
  Each is deleted 30 days after the last lookup. With a note left by
  another server, that server's domain.
- Each account's block list: the addresses and the servers whose contact
  requests and channel invites it does not take.
- With federation on, for conversations your server hosts: the address
  of each account on another server that opened one, with a number and
  when it was last seen, deleted 30 days after; which servers follow
  each conversation, deleted 30 days after the last time one of their
  people opened it; and the encrypted messages waiting to be sent to a
  server that cannot be reached, deleted when delivered or after 24
  hours.
- With federation on, for conversations other servers host: which
  conversations your people opened there and when last, the stored
  messages of each, encrypted, and the times for which a hosting server
  said it dropped messages.

Treat the database, its backups and the Let's Encrypt private key as
secrets: readable by root and the `hermod` user only, and encrypted if
they leave the machine. The config file holds no secrets of its own.

Tokens are kept hashed, so a copy of the database does not let anyone log
in as someone else. If you think someone had the running server itself,
end every login with `hermod-server user logout --everyone --everywhere`;
see [account commands](accounts.md#account-commands).

The database uses SQLite's secure delete, so what is deleted is
overwritten, and the server hands freed space back to the file system.
Old backups still hold what was in the database then: delete them on a
schedule that matches your stored history settings.

## Upgrading

1. Read the changelog, `CHANGELOG.md`. Hermod is very experimental: an
   update can change the protocol, so the apps and the server need
   updating together, and it can mean people set their passwords again or
   link their devices again.
2. Back up the database (above), or rely on the copy the server makes
   itself (below).
3. Install the new version: `git pull` in hermod-pkgbuilds and
   `makepkg -si` again, `scripts/install.sh` again, or the new program by
   hand.
4. See what the update will do to the database:
   `sudo -u hermod hermod-server server status`.
5. Schedule the restart:
   `sudo -u hermod hermod-server server restart --in 5m --reason "Updating."`
   Everyone hears it now and as it comes closer, and the server restarts
   on the new version by itself; see
   [restarting with a warning](#restarting-with-a-warning). Or, to
   restart at once, `sudo systemctl restart hermod`. Either way the apps
   reconnect by themselves.

The program updates the database itself: its migrations are built in, and
each runs once, in order, the first time the new program opens the
database (the server starting, or any `hermod-server` command that
opens it for writing). There is no going back: an older program refuses
a database a newer one has updated, with "updating the database schema
(is the server older than the database?)". To go back to an older
version, restore a copy made before the upgrade.

The program refuses a database that a development build made, with the
same message. Data from development builds is not supported: start with
a new database.

The apps check the protocol version in the discovery document, and refuse
a server whose version is not theirs, saying which one needs updating.

### The copy made before a database update

Before it runs migrations on a database that already holds something,
the server copies the database beside it as `hermod.db.before-NUMBER`,
where NUMBER is the first migration about to run, such as
`/var/lib/hermod/hermod.db.before-0002`. The copy is one whole file,
made with SQLite's `VACUUM INTO`, so it is consistent even while the
server runs. Only the last three copies are kept; older ones are deleted.
If the copy cannot be made, on a full disk for example, the update does
not start.

A copy holds everything the database does and is as secret: keep it as
private as the database, and delete copies you no longer need. To go
back, stop the server, install the older version, and put the copy in the
database's place, removing `hermod.db-wal` and `hermod.db-shm`.

`[database] backup_before_migrate = false` turns the copies off, for those
with backups of their own. It is on to start with.

### Seeing and running an update's migrations

```sh
sudo -u hermod hermod-server server status
```

shows the program's version and build, the config file and database it
uses, and either "Migrations waiting: none. The database is up to date
with this version." or the migrations waiting, each with its number and
name, and where the copy would go. It also lists the copies kept from
earlier updates. It changes nothing, works while the server runs, and may
be run as root.

```sh
sudo -u hermod hermod-server server migrate
```

runs the waiting migrations without starting the server, and says "Ran N
migrations:" with each one, and "The database as it was is kept as PATH."
With nothing waiting, it says "Nothing to do: the database is up to date
with this version." Use it to update in two steps: stop the server,
migrate, look, start.

## Stored history

The server keeps conversations' text and voice messages for members who
were offline, encrypted: it stores the bytes but cannot read or play
them, and does not store who sent each one. It also keeps Admins'
announcements for people who were not logged in.

### How much is kept

Each conversation's history is limited at four levels. Each level can
only keep less than the one above, down to nothing:

1. **The server**, in [`[history]`](configuration.md#history), or as an
   Owner set it: to start with, 30 days and 10,000 text messages, and 24
   hours and 50 voice messages, per conversation, with at most 1,024 MiB
   of voice and 1,024 MiB of text in all. Past those, the oldest go first.
2. **The conversation.** A channel's Admins set it in the channel's signed
   rules. In a contact conversation each of the two people chooses, and
   the shorter choice counts for both.
3. **The person.** Each person can ask their server to give them less of
   the stored history than the conversation keeps, with **Keep my
   history for** in the apps. It is As long as the server allows by
   default, and the apps offer only choices within the server's own
   limit.
4. **The device.** Each device keeps its own history; that is up to the
   apps, not the server.

With `text_days` and `voice_hours` at 0, the server is live only: nothing
is stored.

### What is not kept

- Voice messages shorter than half a second.
- Of a longer voice message, anything past about 6 MiB of sound: the
  rest goes only to those listening live. That is a talk as long as the
  longest talk time limit, 10 minutes, at the highest quality in 10 ms
  packets, so a talk within the limit is always kept whole. A device
  downloads a long voice message in parts.
- Anything for a conversation that has no encrypted group on the server
  yet.
- What one account sends past 64 MiB an hour, after a burst of 16 MiB: it
  still reaches whoever is there, but is not stored.

### When it is deleted

- When it is older, or more, than the limits allow. The server checks
  every minute.
- When a member deletes their own message for everyone, or a channel's
  staff delete one.
- When a contact conversation is closed.
- When a channel is deleted, by its Owners, by the server's staff, or with
  `channel delete`; or its history is purged with `channel purge` or
  `room purge`.
- When a channel moves to a new room, which gives it a new key: the old
  room's history and welcome message are deleted, and members encrypt the
  welcome message again in the new room.

Nothing is deleted by age while the server's clock cannot be trusted; see
[old history is not deleted](troubleshooting.md#old-history-logins-or-invites-are-not-deleted).

## Announcements and the message of the day

Announcements go from the server's Admins to everyone with an account.
They come from the server, not from a person in a conversation, so they
are not end-to-end encrypted. Each is at most 2,000 characters.

```sh
hermod-server announce "Maintenance tonight from 22:00."
```

It answers "Announced. Users logged in hear it within a minute; the
others when they log in in the next 7 days.", with the days as
`[announcements] keep_days` says, or as an Owner set it.

The message of the day is sent at login: what the server is for, its
rules, who runs it. The apps show it at login only when it has changed
since that device last showed it, and at once when it changes, and people
can ask their app to read it again. It comes from `[server] motd` or
`motd_file` in the config, and Admins can change it while the server
runs:

```sh
hermod-server motd
hermod-server motd "Welcome to example.org. Be kind."
hermod-server motd --clear
hermod-server motd --reset
```

Each shows the message of the day afterward, or "There is no message of
the day." With no text, `motd` only shows it. `--clear` leaves no message
of the day; `--reset` goes back to the one in the config. A running
server picks up a change within a minute.

Admins can also send announcements and set the message of the day on the
`/admin` web page, under **Announcement** and **Message of the day**, and
from the apps.

## Channels and rooms

The server knows public channels by name. An invite-only channel has no
name on the server, only a room id, unless its Owner puts it on
[the public list](#the-public-list).

A channel is on this server only, or open to other servers.

- A channel on this server only is written with `&` in front and no
  server after it: `&General`. Other servers are told nothing of it. A
  lookup from another server, that server's copy of the public list and
  a request to join from one of its accounts are answered exactly as
  for a name that no channel has. An account of another server that
  tries to open it is answered "You do not have access to that
  conversation.", as for a room it has no key to. Nothing about the
  channel crosses a link to another server. A room's id follows from a
  public channel's name, so another server can ask for the room of a
  name it guesses. It gets the same answer, "You do not have access to
  that conversation.", for a channel on this server only, for a name
  that no channel has and for a wrong key, and your server looks up
  the same things before each of those answers. Your server starts no
  room for an account of another server: such an account opens only a
  room that one of your accounts started. A report from another server
  that names the channel's room is refused like one that names a room
  your server does not have.
- A channel that is open to other servers is written with `#` in front
  and the server after it: `#General@example.org`. Accounts of the
  servers yours talks to can find it and join it.

New channels are on this server only. That is the default, and it holds
for public and for invite-only channels. The person who creates a
channel can open it to other servers as they create it, and one of the
channel's Owners can open it later, from an app. Opening a channel moves
it to a new room and changes its address from `&General` to
`#General@example.org`. Links to it that were made before stop working.
Only an account of your server gives a channel that your server hosts a
public name. An Owner of the channel on another server who tries is
told "Only an account of example.org can make a channel public there.",
whatever the name is, so the answer does not say which names your
channels have.
There is no command for opening a channel on the server, and nothing
makes an open channel local again.

A server with federation off has no channels that are open to other
servers. A request to create one, or to open one, is refused: "This
server does not talk to other servers, so its channels live on it
only."

A server has one public channel of a name. `&General` and
`#General@example.org` cannot both exist, however the name is
capitalized, and neither can exist beside an invite-only channel that
is on the public list as General.

A server also takes no public name, and no name for the public list,
that looks like one it has. It compares the skeletons of the names, as
Unicode Technical Standard #39 defines them: a Cyrillic or Greek letter
in place of a Latin one, a capital I or a digit one for a small l, a
zero for the letter O, and r and n for m, give the same skeleton. Letter
case does not matter. The person is told "That name looks too much like
Help, which already exists." The server keeps the skeleton beside each
name.
Invite-only channels that are not on the public list are not compared:
the server does not know their names. To keep one name from being
used at all, a server Admin blocks it from an app: `server block NAME`
in the terminal clients.

A person's address has no sign in front: `kim@example.org`. Where a
command takes a public channel as NAME, you can type any of these, for
a channel of either kind:

- The bare name: `General`.
- The name with `&` or `#` in front: `'&General'`, `'#General'`.
- The whole address: `'#General@example.org'`. The domain must be your
  server's own. For another server's the command says
  "#General@example.net is on another server. This command is for the
  channels of example.org."

`&General@example.org` is refused: "A channel written with & is on one
server only, and has no server in its address. Type &General, or
#General@example.org for a channel that other servers can reach."

Most shells read `#` as the start of a comment and `&` as the end of a
command. Put a name or address that starts with either in quotes, as
above, or type the bare name.

`General@example.org` without the `#` is refused, because that is how a
person's address is written: "A channel's address starts with #. If you
mean the channel, type #General@example.org." Where a command takes an
account, a whole address may have `@` in front, as in
`@kim@example.net`, and a channel's address is refused:
"#General@example.org is a channel, not a person. A person's address
looks like kim@example.org."

- `channel list`: lists the public channels' addresses, one on each
  line: `&General` for a channel on this server only,
  `#General@example.org` for one that is open to other servers. An
  invite-only channel that is on the public list has a line too, such
  as "&Choir: invite only, on the public list. For the choir". The last
  line counts the rest: "N invite-only, not listed." With none, "No
  channels yet."
- `channel list --rooms`: lists every channel on one line each, with its
  room id, its Owners, how many members it has and, if it is suspended,
  "suspended". A public channel starts with its address, such as
  "&General: room ROOM, owned by kim@example.org, 12 members". An
  invite-only channel starts with "Invite-only, this server only: room
  ROOM" or, when it is open to other servers, "Invite-only: room ROOM".
  When it is on the public list it starts with "Invite-only, on the
  public list as &Choir: room ROOM". Members are the accounts that
  opened the channel in the last 30 days.
- `channel delete NAME`: takes a public channel out of the directory,
  deletes its conversation, stored history and members, and forgets the
  rooms it moved away from. Those in it are removed from the conversation;
  a channel created later with the name starts a new one.
- `channel reset NAME`: starts a broken or taken-over public channel's
  conversation over with a fresh group. Members join the new one the next
  time they connect.
- `channel reset-room ROOM`: the same by room id, for an invite-only
  channel.
- `channel purge NAME`: deletes a public channel's stored history and
  welcome message, and answers "Deleted N stored items from NAME."
- `room purge ROOM`: deletes any room's stored history and welcome
  message, by room id. For a room a channel moved away from, it forgets
  the room altogether.

`channel delete` needs a name, so it cannot delete an invite-only
channel; the server's Moderators can, from the apps. `channel reset-room`
and `room purge` work on one by room id.

### The public list

Every account on your server can ask it for its public list of
channels. The list has every public channel, by name. It also has the
invite-only channels that their Owners put there, each with the name
and the short description its Owner wrote.

An invite-only channel on the list is still invite-only. Its key is
random and your server does not have it, what is said in it is
end-to-end encrypted, it counts under `private_members` and
`private_per_account`, and it takes a new member only with an invite
link. Listing shows your server, and everyone who can see the list,
the name and the description, which your server otherwise does not
have. The apps say so before the Owner lists a channel.

Who can list a channel follows `[channels] public`. With `"staff"`,
which is what a new server starts with, only your staff (Owners, Admins
and Moderators) can put a channel they own on the list. With
`"everyone"`, every account can list a channel it owns. With
`"admins"`, only your Owners and Admins can, and a Moderator is told
"Only the server's Admins and Owners can put a channel on this server's
public list." With `"nobody"`, nobody can. An account you keep out of public channels with
`user restrict` cannot list one. The refusals are "Only server staff can
put a channel on this server's public list." and "Nobody can put a
channel on this server's public list."

A name on the list is one name on your server. A listed channel cannot
take the name of a public channel or of another listed channel, however
it is written, and nobody can create a public channel with a listed
name: "A channel with that name is on this server's public list
already." A blocked channel name cannot be listed either. A description
has at most 200 characters on one line. The list holds at most 500
channels for one request.

Someone who sees a listed invite-only channel can ask to join it. Your
server keeps the request, which is the asker's address and the time, and
shows it to the channel's Admins and Owners when they have the channel
open. It shows it to nobody else. An Admin lets the person in by sending
them an invitation, or declines. The invitation and the answer to a
declined request are encrypted notes between the two accounts, so your
server does not learn which it was: it is told only that the request
was answered, and stops showing it. This is how requests are kept:

- One account has at most one request waiting for one channel, and a
  channel has at most 100 waiting. At most 25 of them are from the
  accounts of any one other server, so one server cannot fill a
  channel's list. Your own server's accounts are not held to that.
- A request waits for 30 days and is then deleted.
- After a request is answered, the same account cannot ask that channel
  again for 24 hours.
- Asking counts toward the same limits as contact requests. One account
  asks one channel 6 times a minute after a burst of 20, and leaves 60
  notes a minute in all after a burst of 100.
- A request from an account the channel banned is answered like any
  other, the first time and when the account asks again. Your server
  keeps it as it keeps the others and never shows it to the channel's
  Admins. It does not count toward the channel's 100.
- The channel's Admins can turn requests off in the channel's rules. The
  list then shows the channel without a way to ask.

A suspended channel is not on the list while it is suspended. A channel
that is deleted, or that is made public, leaves the list, and the
requests to join it are deleted. A channel that moves to a new key stays
on the list with its requests.

- `channel unlist NAME` takes an invite-only channel off the list:
  "Took #Choir@example.org off the public list. Requests to join it that
  waited are dropped. Its Owners can list it again." NAME is the name on
  the list, or the room id. It is in `audit list` as "operator took off
  the public list ROOM: #Choir@example.org." Members who have the
  channel open learn of it the next time they open it. To keep a channel
  off the list, suspend it with `channel suspend`.

The commands that take an invite-only channel's room id also take the
name it is listed under: `channel suspend Choir`,
`channel link list Choir`, `channel max-members Choir 50`.

With federation on, the servers yours talks to can ask for the list, and
their people can ask to join a listed channel. See
[what other servers learn](#what-other-servers-learn).

### A channel's own member limit

A channel can have as many members as `[channels] private_members` says
for an invite-only channel, 100 to start with, and `[channels]
public_members` for a public one, 1,000 to start with. You can give one
channel its own number, larger or smaller.

- `channel max-members NAME N` sets it: "General can have 40 members."
  `N` is at most 100,000. `0` is no limit: "General can have any number
  of members."
- `channel max-members NAME default` puts the channel back on the
  server's number for its kind: "General can have as many members as the
  server allows a channel of its kind."

`NAME` is a public channel's name, or an invite-only channel's room id,
which `channel list --rooms` shows. For an invite-only channel the
answers start with "That invite-only channel" in place of a name. The
number stays with the channel when its Owner moves it, makes it public
or makes it invite-only. Those who are members already stay, whatever the
number: a lower number only keeps new members out. Each change is in
`audit list`, as "operator set how many members there can be in
#General@example.org: 40." Admins and Owners can do the same under
**Members per channel** on the `/admin` web page. There is no command
that shows who a channel's members are.

### Invite links to an invite-only channel

An invite-only channel takes a new member only with an invite link that
your server knows. A link holds the channel's key and a join ticket. The
app that makes a link tells your server the hash of the ticket, how long
the link lasts, how many accounts it lets in, and a label if the person
wrote one. Your server never has the link, the key or the ticket, so it
cannot make a link or show one. It sees a ticket once, when someone
joins with it, checks it against the hashes it keeps, and counts one
use. It does not write tickets or their hashes to the log or to `audit
list`.

The app that makes a link signs it with its account's key: the room,
the maker's address, the hash of the ticket, the public half of the
ticket's key, how long the link lasts, how many accounts it lets in,
whether it is a guest pass and for how long, whether it is
listen-only, its label, and the time. Your server refuses a link with
no signature: "That invite link cannot be made." It refuses one signed
more than 5 minutes from its own clock: "That invite link was signed
at another time than this server has. Check the clock of your device."
It keeps the signed link with the hash.

Your server never sees a ticket. The app of whoever joins with a link
signs for it twice: with the account's key, and with the ticket's key.
Your server checks the second signature against the public half that
the link's maker signed. So a copy of your database lets nobody into
an invite-only channel.

- From someone on the channel's staff, your server takes a link only if
  the signature is by a key on the channel's signed staff list, and
  refuses any other: "That invite link is not the one a member of the
  channel's staff signed." A server between that person's app and yours
  can therefore not change the link or make one in their name.
- From any other member, your server keeps the signature as it comes.
  It has no list of members' keys to check it against. The members'
  apps check it, against the keys in the channel's encrypted group.
- An account that joins with a link signs for it with its own key: this
  account joins this channel with this ticket, as a guest for the time
  the link says or as a member, to listen only or not, at this time.
  Your server lets nobody in without that signature. It checks it
  against the key the account publishes, which for an account of
  another server it asks that server for. It refuses a signature that
  is for another account, another ticket or other terms than the link
  has, or that was made more than 5 minutes from your server's clock.
  The person's app then says "This invite link did not check out", and
  no use of the link is counted. A server clock that is more than 5
  minutes off refuses every join with a link.
- Your server hands the signed link to the account that joined with
  it, and what the account signed for it, each time one of its devices
  opens the channel. The device shows both to the channel's members
  inside the encrypted group, in the change that brings it into the
  group. Your server cannot read that, and cannot leave it out. The
  members' apps check the link against its maker's key, and take out
  of the group an account that shows no link, or one whose link does
  not check out. Only an account that already has a device in the
  group, or is on the channel's staff, comes in without a link. So
  your server's word alone lets nobody stay, and the channel's key
  alone gets nobody in.
- A link ends with its maker's place in the channel. Your server
  revokes the links of an account that leaves the channel, that the
  channel's staff kick from it, that the channel's rules ban, or that
  your staff block from it.
- A link lets one account in once. An account that left the channel or
  was kicked from it does not come back with the link it joined with.
  The person's app says "This invite link has been used up."
- Your server is the only one that counts a link's uses. The members'
  apps cannot see that a link was used before. So after a kick, your
  server is what keeps the kicked account from coming back with the
  link it joined with. The channel's Admins and Owners do not have to
  rely on that: their apps have **Kick and change key...**, which kicks
  the account and moves the channel to a new key at once. Your server
  sees a kick and then a move to a new room, as after a ban. The old
  room's links are deleted with the move, and the members' apps take
  nobody into the new room with a link for the old one.

An account that opened the channel in the last 365 days is a member and
opens it again without a link, unless the channel's staff kicked it
since. So does an account on the channel's staff. Anyone else needs a
link that has not ended, has a use left, has not been revoked, and
that the account has not joined with before. A channel has at most 100
open links.

An account makes at most 20 links at once, and 60 an hour after that,
invite links and contact links counted together. Past that the app
says "You are making links too fast. Wait a few minutes." Of the links
that ended, the server keeps the newest 200 for each channel and
forgets the older ones at once.

The channel's own Admins and Owners manage its links from their apps.
Any member can make a link unless the channel's Admins keep that to the
channel's staff. You can list and revoke links from the command line:

- `channel link list ROOM` lists the open links, one a line, as in "12:
  made by kim@example.org at 2026-12-12 09:30 UTC, label Choir, ends
  2026-12-19 09:30 UTC, 3 uses left, used 2 times." A link with no end
  says "does not end", and one with no number says "any number of uses".
  With none it says "No open invite links."
- `channel link revoke ROOM ID` revokes one link by its number: "Revoked
  invite link 12. Nobody can join with it now. Those who joined with it
  stay."
- `channel link revoke-all ROOM` revokes every link of the channel:
  "Revoked 3 invite links. The channel's key did not change, nobody is
  banned, and its members stay."

`ROOM` is the channel's room id, which `channel list --rooms` shows.
Each revocation is in `audit list`, as "operator revoked invite links to
ROOM: link 12." or "operator revoked invite links to ROOM: all, 3." A
public channel has no invite links: "#General@example.org is a public
channel: anyone can join it, and it has no invite links."

Revoking links does not put anyone out. To close a channel, see
[suspending a channel](#suspending-a-channel). Links and invitations
made before your server had join tickets hold a key and no ticket, and
let nobody new in. Members share new links.

### Guest passes

A join ticket to an invite-only channel can be a guest pass: its maker
gives it a length, at most 30 days, and whoever joins with it is a
member for that long, counted from joining. Your server keeps the end
with the membership and tells the channel's members who is a guest
until when.

- A guest's app signs for the pass as for any invite link, and the
  signature says how long the pass lasts. Your server keeps what the
  guest signed with the membership, and hands it to the channel's
  members with the list of guests and again when the pass ends. Their
  apps take the guest out of the channel's encrypted group only on that
  signature. Your server's word alone takes nobody out of a group.
- Your server looks for passes that are over every 2 seconds. It puts
  the guest's connections out, forgets the membership, and tells the
  channel's members. The account opens the channel again only with a
  new ticket. A guest pass lets each account in once: the same pass
  does not let a guest whose time ended in again, even with uses left.
  For that, your server keeps the address of each account that joined
  with a guest pass until the pass is forgotten.
- A guest who left still holds the channel's key. Your server tells the
  channel's Admins and Owners who are connected that the channel is due
  a move to a new key, and tells each of them who opens the channel
  while a move is due. It takes a move to a new key from an Admin or an
  Owner of the channel. A move is due no sooner than an hour after the
  channel's key last moved, so guests who leave within an hour are
  covered by one move. While one is due, your server tells them again
  every 5 minutes. One of their apps moves the channel. Your server
  cannot: it has no key. Until one of them is connected, the channel
  keeps its key.
- An Admin or Owner of the channel can make a guest a member whose time
  does not end. The channel's signed rules then say that the guest was
  kept, and your server ends the pass. Someone on the channel's staff is
  never put out as a guest.
- Your server ends passes by its clock. After the clock jumps by more
  than an hour, or reads a time before 2026, it ends no pass for a day,
  as it deletes nothing else by time then.
- A guest makes no invite links: one would let the guest back in for
  good when the pass ends. Your server refuses with "You are a guest of
  this channel. Guests cannot invite people to it."
- A guest counts as a member for the limit on members.
- When a guest from another server is put out, and nobody else of that
  server is in the channel, your server stops sending that server what
  the channel keeps.
- There is no setting and no operator command for guest passes. Nothing
  about one is written to the log or the audit record.

In the database, `join_tickets.guest` is the number of seconds a guest
pass gives, and `channel_members.guest_until` is when a guest's
membership ends. For every join with a link your server keeps
`join_tickets.record`, the link as its maker signed it,
`channel_members.join_ticket`, the signed link a member joined with,
and `channel_members.join_accept`, what the member's app signed to
join. `room_commits.accept` is what a member signed, kept with that
member's changes to the encrypted group.

### Listeners

A Listener is a member of a channel who hears and reads, and does not
talk, write or react. A channel's Admins and Owners list its Listeners
in the channel's signed rules, which your server keeps and checks as it
does bans. A join ticket can also be listen-only: whoever joins with it
is a Listener from the first moment, and your server keeps that with
the membership until the rules list the account or an Admin or Owner
of the channel clears it.

The rules list a mark of each Listener's address: 22 characters made
from a hash of the address. The members' apps take nothing new from an
account whose mark is listed, live or stored. What they already have
from that account stays. No clock is involved, so a Listener's device
that lies about the time gains nothing.

For someone who joined with a listen-only link, the members' apps go by
what that account signed when it joined, which your server hands them.
They hold the account to listening until the channel's signed rules say
that an Admin or Owner cleared it. Your server's word alone frees
nobody: an app that has the signature keeps to it while the channel is
open, even if your server stops listing the account. What the account
signed names the room the channel was in. When the channel changes its
key, the Admin's or Owner's app that changes it writes these accounts
into the new room's signed rules as Listeners, so the members' apps
hold them to listening there too. Your server goes on refusing them
the floor and their messages, as it did.

- Your server refuses a Listener the floor, messages and nudges. The
  person's app is told, and says so.
- An invite link that a Listener makes is listen-only. Your server
  refuses any other from a Listener: "You listen in this channel, so an
  invite link you make is listen-only."
- Someone on the channel's staff is never a Listener, whatever the
  rules list.
- A Listener counts as a member for the limit on members, and receives
  what the channel's members receive.
- Rules list at most 1,000 Listeners, each as a mark of 22 characters.
  That many take about 25 KiB of the 64 KiB a channel's rules can have.
  Your server refuses rules that list more, or anything that is not a
  mark, such as an address: "A channel's rules list at most 1,000
  Listeners, each as a mark of 22 characters."
- There is no setting and no operator command for Listeners. Server
  staff cannot make anyone a Listener. Nothing about one is written to
  the log or the audit record.

In the database, `join_tickets.listener` marks a listen-only link and
`channel_members.listener` marks a member who joined with one.

### Contact links

A person can share a contact link, which lets whoever holds it send
them a contact request even when they take requests from nobody new.
Their app makes the link's ticket, and your server keeps only its hash,
in the same table as the join tickets, with when it ends and how many
uses it has left. An account has at most 100 open contact links, and
the server keeps the newest 200 of an account's links that ended. Your
server keeps the address of each sender a link let through, so that it
counts one use for each sender. It takes only a whole address, at most
320 bytes long. A link made with no number of uses lets through 100,000
senders, the most uses a link can be given, and then counts as used up.
A link that ended lets nobody through, the senders it
let through before included. There
is no setting and no operator command for them: the person lists and
revokes their own links in their app. Nothing about a contact link is
written to the log or the audit record. See
[what the server stores](privacy-for-operators.md).

### What an invite-only channel with a widely shared link is

An invite-only channel whose link is posted where anyone can find it
works like a public channel that your server cannot see into. Your
server does not know its name and cannot read or hear anything in it.
You cannot moderate what is said there. Its moderation rests on four
things:

- The channel's own Admins and Owners, who remove and ban people, set
  its rules, and revoke its links.
- Reports from its members, to the channel's staff and to you. A report
  shows you only what the reporter chose to include.
- `channel suspend ROOM`, which closes the channel for everyone when a
  report shows that the channel itself is the problem.
- The member limit, `[channels] private_members`, 100 to start with, and
  the limits a link has: its expiry and its number of uses.

### Suspending a channel

Suspending a channel closes it for everyone until you lift the
suspension. Use it when a channel itself is the problem and you want
time to look into it without deleting anything.

- `channel suspend NAME [--reason TEXT]` suspends the channel: "General
  is suspended. Nobody can open it until you lift the suspension.
  Nothing in it is deleted. A running server puts out those who have it
  open within 30 seconds." `--reason` is for the record of what the
  staff did, at most 500 characters. Nobody in the channel is shown it.
- `channel unsuspend NAME` lifts it: "General can be opened again."

`NAME` is a public channel's name, or an invite-only channel's room id.
The server knows an invite-only channel only by its room id.
`channel list --rooms` shows the room ids, and a report about an
invite-only channel names its room id too. For an invite-only channel
the answers start with "That invite-only channel" in place of a name.

While a channel is suspended:

- The server opens it for nobody: not its members, not its Owners and
  not your staff. This is the same for public and invite-only channels.
- Everyone who has it open is put out and told "An Admin of example.org
  suspended General. Nobody can open it until the suspension is lifted.
  It stays in your channels, with its history.", with your server's
  domain. Their apps open it again the next time they connect after you
  lift the suspension.
- With [federation](#federation) on, people on other servers are put
  out and refused in the same way, and their apps name your server.
- Nothing is deleted. The stored history, the members, the rules and
  the channel's encryption stay as they are, and a public channel keeps
  its name. When you lift the suspension the channel goes on as it was.
- The channel stays in the directory and in people's channel lists.

Suspending and lifting are written to the record of what the staff did
(`audit list`), with the reason. A public channel is recorded by its
address, such as `#General@example.org`, and an invite-only channel by
its room id.

Your server's Moderators, Admins and Owners can suspend a channel from
the apps too, in the staff's list of channels.

Suspending a channel does not let anyone read it. The server cannot
read what is said in a channel, suspended or not.

### Blocking an account from one channel

Your staff can keep one account out of one channel that your server
hosts. The account is put out of the channel and cannot open it until
it is unblocked. Nothing else about the account changes: it keeps its
contacts, its other channels and its login.

- `channel block NAME ACCOUNT` blocks the account: "Kim is blocked from
  that channel until you let them back in. A running server puts them
  out within 30 seconds, if they have it open."
- `channel unblock NAME ACCOUNT` lets the account in again: "Kim can
  open that channel again."

`NAME` is a public channel's name, or an invite-only channel's room id.
`ACCOUNT` is the name of an account on your server, or the full address
of an account on another server, such as `kim@example.net`. With
[federation](#federation) on, people on other servers can join the
channels your server hosts, and this is how you keep one of them out of
one channel. To keep an account of another server out of all your
public channels, use `user restrict` with its full address. To stop
hearing from an account or a whole server everywhere, use the
[federation blocks](#federation).

Someone who is blocked from a channel and tries to open it is told
"Server staff have blocked you from this channel." This is separate
from a ban by the channel's own Owners, Admins and Moderators, which is
part of the channel's signed rules. A block here is kept only by your
server, and only your server's staff can lift it.

`channel list --rooms` shows who is blocked from each channel, after
"blocked:". Blocking and unblocking are written to the record of what
the staff did (`audit list`), with the account and the channel.

Your server's Moderators, Admins and Owners can do the same from the
apps, in the staff's list of channels. There they type an account's
name, or its full address for an account on another server.

### Which servers a channel takes people from

With [federation](#federation) on, people on other servers can join the
channels your server hosts. Two lists decide which servers a channel
takes people from. A channel with neither list takes people from every
server yours talks to.

- **The staff's list.** An Owner or Admin of a channel sets it from the
  app. It is part of the channel's signed rules, so every server and
  every member's app holds people to it, your own server's people too.
  The list always names the channel's own server.
- **Your list.** You set it for a public channel with the commands
  below. Only your server holds people to it, and only people on other
  servers: your own server's people are not held to it.

Someone on a server that either list leaves out cannot open the
channel. Your server puts the people of such a server out of the
channel, stops sending that server anything of the channel, and tells
it to delete what it kept of the channel. It answers that server's
lookups of the channel's name as if there were no such channel.
Someone your list keeps out is told "This channel does not take people
from your server." Someone the staff's list keeps out is told what a
banned person is told.

- `channel servers NAME` shows both lists of a public channel. With no
  list of yours it says "NAME takes people from any server: no list is
  set here." With one, "NAME takes people on other servers only from:
  DOMAINS." Then "Its staff's rules list no servers.", or "Its staff's
  rules take people only from: DOMAINS."
- `channel allow-server NAME DOMAIN` puts a server on your list. The
  first server starts the list, and the command says "NAME now takes
  people on other servers only from DOMAIN. People on any other server
  are put out of it. A running server follows within seconds." For
  each server after that it says "NAME takes people from DOMAIN too. A
  running server follows within seconds."
- `channel remove-server NAME DOMAIN` takes a server off your list. Its
  people are put out of the channel. When the last server goes, the
  list is gone, and the command says so: the channel takes people from
  any server again.
- `channel any-server NAME` deletes your list. It says "Deleted NAME's
  list. It takes people from any server again."

A running server follows each of these within 5 seconds, without a
restart. The commands need the channel's name, so they work on public
channels only. The staff of an invite-only channel set its list from
the app. Your list moves with a channel that its Owner moves to a new
key, and goes when the channel is deleted. Neither list lets in a
server that yours does not talk to: see
[which servers yours talks to](#which-servers-yours-talks-to).

## Federation

Federation lets your server talk to the servers of other domains. It is
off unless you turn it on, and a server with federation off has no
server-to-server address at all: `/s2s/` answers "not found", and its
discovery document says `"federation": null`.

Federation is as experimental as the rest of Hermod, and has not had an
independent audit.

In this version servers prove who they are to each other, and you choose
which servers yours talks to. People on your server can look up people
and public channels on those servers, send and get contact requests and
channel invites across them, and share conversations with people there:
messages, nudges, status, stored history and voice. Voice between two
servers goes over QUIC, so talking across servers needs
[`[quic]`](configuration.md#quic) on at both.

### Turning it on

1. Set `enabled = true` under `[federation]` in the config file. See
   [`[federation]`](configuration.md#federation) for every key.
2. Pass `/s2s/` through nginx, with the WebSocket at `/s2s/1/ws` in a
   location of its own. See
   [the server-to-server address](tls-and-nginx.md#the-server-to-server-address).
3. If the people's domain is on another machine, pass
   `/.well-known/hermod` on from there instead of serving a copy. See
   [the people's domain](tls-and-nginx.md#the-peoples-domain).
4. Keep `[quic] enabled = true`, the value to start with, and let other
   servers reach its UDP port, 7373 to start with. Let your server send
   UDP to other servers' ports too. Without QUIC nobody talks across
   servers with yours. See
   [the voice link between servers](tls-and-nginx.md#the-voice-link-between-servers).
5. Restart the server. It makes its signing key the first time it starts
   with federation on.
6. Run `hermod-server config check`. It shows "Federation: on", the
   address other servers reach yours at, and the signing key.
7. Run `hermod-server federation ping DOMAIN` against a server you
   know. See [checking that two servers accept each other](#checking-that-two-servers-accept-each-other).

To turn it off, set `enabled = false` and restart the server. The keys
and lists stay in the database.

### What other servers learn

A server yours sends a request to, or that fetches your discovery
document, learns:

- Your server's domain and the IP address its requests come from.
- Your server's signing keys, the address in `[federation] endpoint` and
  `[federation] contact`, which are public in the discovery document.
- When your server sends it a request.

Your server learns the same of every server that sends it a request. It
keeps what [the database holds](#what-is-in-the-database-and-what-must-stay-secret)
of each. Nothing said in a conversation is in any of this: what people
say is end-to-end encrypted on their devices.

When someone on your server looks up a person or a public channel on
another server, that server learns that someone on yours asked about
that name. It does not learn who asked. Your server keeps the answer for
5 minutes and does not ask again in that time.

When someone on your server opens a conversation that another server
hosts, that server learns the person's address, that they have the
conversation open and when, whether they are invisible, and when they
send something. It does not learn their IP address, their devices' push
addresses or what they ask of the stored history. For a conversation
your server hosts, your server learns the same of the people on other
servers. See [conversations across servers](#conversations-across-servers).

A server whose people opened a channel that your server hosts is sent
what the channel keeps from then on: the encrypted messages and when
each was sent. Your server stops sending it when that server has nobody
left who may be in the channel. That is the case when every account of
that server that opened the channel in the last 30 days is banned by
the channel's rules, blocked from the channel by your staff with
`channel block`, cut off with `federation block-account` or, for a
public channel, kept out of public channels with `user restrict`. Your
server then drops what waited for that server of the channel and tells
it to delete what it kept of it. This happens within 30 seconds of the
ban or block, and within seconds for a ban by the channel's staff. If
one of that server's people is let back in, it is sent the channel
again from when that person opens it.

When someone on your server sends a contact request or a channel invite
to a person on another server, that server learns the sender's address
and whom the note is for. It needs both to keep each sender within
limits and to honor the block list of the person the note is for. The
note itself is encrypted for that person. Neither server can read it.

Other servers can look up the accounts and public channels on yours:
each account's public keys, device certificates, signed device list and
encrypted profile, and each public channel's name. That is what your
own people get from the directory. An invite-only channel is not shown
to them unless its Owner put it on [the public list](#the-public-list).

A server yours talks to can ask for your server's public list. It is
given the public channels by name and the listed invite-only channels
with their names and descriptions. A channel that does not take people
from that server, by its rules or by `channel allow-server`, is left
out, and looking it up answers that there is no such channel. A request
for the list counts as one lookup under `lookups_per_minute`.

When someone on another server asks to join a listed invite-only channel
on yours, your server learns that person's address and which channel
they ask for, and keeps the request as it keeps one from its own people.
Each request counts as a note under `notes_per_minute` and
`notes_per_sender_per_minute`. When someone on your server asks to join
a channel on another server, that server learns their address and which
channel they ask for. A server cannot put a channel on another server's
list: only your own accounts list channels on yours.

### Conversations across servers

Every conversation is hosted by one server. A public channel is hosted
by the server it is on. An invite-only channel is hosted by the server
of whoever made it. A conversation between two contacts is hosted by
the server of whoever added the other first.

When someone on your server opens a conversation that another server
hosts, your server opens one WebSocket to that server, at `/s2s/1/ws`
under its `[federation] endpoint`. It carries every conversation the two
servers share, and your server closes it 3 seconds after the last of
your people leaves the last one open there. Other servers open the same link to yours for the
conversations your server hosts.

- **The hosting server** does what a server does for any conversation:
  it keeps the group's encrypted state, takes the first change of
  members in each step, and holds everyone to the channel's rules and
  bans, by address. It knows which accounts on which servers have the
  conversation open, and when each sends something.
- **The other server** passes its people's requests on and passes the
  answers back. It checks each device's proof that it holds the
  conversation's key before it passes anything on. It answers history
  requests itself, and it keeps push subscriptions to itself.
- **Stored messages** are kept by each server for its own people,
  encrypted, under its own `[history]` settings and the conversation's
  history setting. A server that does not host a conversation keeps a
  message only when the hosting server keeps it too. When the sender
  deletes a message, the hosting server tells every other server, and
  each deletes its copy.
- **A channel's staff** can be on any server. The rosters and rules of
  a channel are signed by its staff's own keys, and the hosting server
  and every member's device check them, so no server can put staff in
  or change the rules. What staff sign for a single request (taking
  over from whoever is talking, a kick, a channel nudge, the welcome
  message, deleting someone's item, making the channel invite-only or
  public, deleting it) names the hosting server, the staff member's
  address and the time. The hosting server takes it only from that
  account, within 2 minutes of its own clock, and once. So your server
  cannot use what one of your people signed for anything else.
- **Bans** name a whole address, or a whole server as `@example.net`.
  The hosting server keeps banned accounts out, and so does the
  server of each banned account: yours does not open a channel on
  another server for one of your people whom its signed rules ban, and
  puts them out when new rules ban them. Rules that ban a bare name
  are refused.
- **A channel that changes its key**, to become invite-only or public
  or to shut out someone banned, stays on its hosting server. That
  server deletes what it kept of the old room, and tells every other
  server to delete its copy.
- **Voice** passes through the hosting server. It gives the floor, so
  one person talks at a time whatever server they are on, and it holds
  everyone to the talk time limit. A talker's own server sends each
  audio frame to the hosting server and, at the same moment, to its own
  other people in the conversation. The hosting server sends one copy
  to each other server with people in the conversation, however many
  listen there: about 59 kbit/s of sealed sound for each such server
  while someone talks at standard quality in 10 ms packets, and about
  83 kbit/s at high. In 20 ms packets it is about 42 kbit/s and about
  66 kbit/s. No server keeps frames back: each is passed on as it arrives.
  The audio stays end-to-end encrypted, and no server can hear it.
- **The voice link.** Audio between two servers never goes over the
  WebSocket. It goes over a QUIC connection beside it, to the UDP port
  in the other server's `[quic] bind`, so a lost packet costs the
  audio in it and never holds up the audio behind it. Your server opens
  the voice link when it opens the WebSocket and closes it with it. It
  first asks the other server for a ticket with a signed request,
  `/s2s/1/quic-ticket`, and shows the ticket on the connection: that is
  how the other server knows the connection is yours. A ticket is good
  once, for 60 seconds. Without a voice link, messages still cross.
  Someone on your server who presses the push-to-talk key in a
  conversation the other server hosts is told "Can't talk: the voice
  link to SERVER is not open.", and nobody on your server hears live
  what is said there. Voice messages the hosting server keeps still
  arrive. See
  [the voice link between servers](tls-and-nginx.md#the-voice-link-between-servers).
- **Stored voice messages**: the hosting server keeps a voice message
  as it does for a conversation of its own, and sends it whole to every
  other server with people in the conversation once the talker has
  finished. Each of those keeps it for its own people, under its own
  `[history]` settings, whether or not anyone there was listening. A
  voice message is at most about 6 MiB, and goes in parts that each fit
  one frame of the link, one delivery after another. A server keeps it
  once every part has come.
- **Push notifications** stay with each person's own server. When
  someone starts talking, the hosting server tells every other server
  with people in the conversation: on the link if there is one,
  otherwise with a request to `/s2s/1/wake`, at most once a minute for
  each conversation and server. Each server then sends its usual push
  to its own devices that watch the conversation and do not have it
  open. Your server wakes a device at most once every 30 seconds about
  the conversations one other server hosts, whichever conversation it
  is, and at most once a minute about one conversation, whatever that
  server asks. The gap is for each device apart, so it never holds
  back another device. The hosting server never learns a push
  address.
- **A server that cannot be reached** misses nothing for 24 hours. The
  hosting server holds what the conversation keeps for it, encrypted,
  and sends it when it is back, trying again after 2 seconds, then 4,
  and so on up to every 5 minutes. A server that starts again asks
  every hosting server for what waits. After 24 hours, or past
  `queue_megabytes` for that server or `queue_total_megabytes` for all
  servers together, under
  [`[federation.limits]`](configuration.md#federationlimits), the
  hosting server drops the oldest, and that server's people are told
  "Some messages ... may be missing". What was delivered is deleted
  from the queue at once.
- **When the hosting server cannot be reached**, your people cannot send
  in that conversation, and their apps say so. Your server tries again
  after 1 second, then 2, and so on up to every minute, for as long as
  one of your people has the app open on that conversation. Each wait
  is that long plus a random part of up to as long again, so that
  servers which lost a server at the same moment do not all come back
  at the same moment. No other
  server takes over: one server orders each conversation, so its group
  cannot split.

When you block a server, the links to and from it close within 5
seconds, what your server held for it is deleted, and your people get
"Your server does not talk to SERVER" for conversations it hosts. What
your server keeps of those conversations for your own people stays
until its history settings delete it.

`hermod-server federation list` shows, for each server, how many items
wait to be sent to it and their size.

### Signing keys

Every request from your server to another is signed with an Ed25519 key.
Other servers check the signature against the keys in your discovery
document. The server makes the key the first time it starts with
federation on and keeps it in the database. `hermod-server config
check` and `hermod-server federation list` show its id and its
fingerprint.

The server replaces the key by itself every `[federation] key_days` days,
365 to start with. To replace it yourself:

```sh
hermod-server federation rotate-key
```

It says "Made key ID, fingerprint FINGERPRINT. It is published at once
and signs from TIME." and "Key OLD signs until then and stays published
until TIME, so what it signed still checks out." The new key signs two
hours after it is made. Other servers keep your discovery document for an
hour, so by then each of them has the new key. The old key stays
published for `[federation] key_overlap_days` days, 7 to start with.

If a key may have leaked, for example with a copy of the database, revoke
it:

```sh
hermod-server federation revoke-key ID
```

It says "Revoked key ID. This server signs with key NEW." The revoked key
is listed as revoked in the discovery document for 30 days. If it was the
key in use, a new key signs at once. The server then tells every server
it talked to in the last 30 days to fetch the discovery document again:
within seconds if it is running, when it starts if it is not. A server
fetches another's document for such a notice one fetch at a time. A
notice that comes during a fetch brings one more fetch after it, so
no flood of notices, not even one signed with a stolen key, keeps the
revocation from being read. A server
that misses that stops accepting the key within 24 hours. A key that is
revoked cannot be brought back.

`federation rotate-key` and `federation revoke-key` answer "Federation is
off." when federation is off.

### Which servers yours talks to

With `[federation] mode = "open"`, the mode to start with, your server
talks to every server that is not blocked. With `mode = "allowlist"` it
talks only to the servers you allow.

A server is blocked when it is in `[federation] block`, in the block
file, or blocked from the command line. A block wins over every allow.
Your server refuses a blocked server's requests with "this server does
not talk to yours", before it fetches anything from it, and sends it
nothing. A link that server has open is closed within seconds, whether
or not anything is being said on it.

When a server is blocked, or no longer allowed, your server also deletes
what it keeps from it: the contact requests and channel invites it left
that are still waiting in inboxes, and what it answered about its
accounts. The log says "dropped what was kept from a server this one
does not talk to", with the domain and the number of notes. People on
your server who look someone up there are told that their server does
not talk to that server.

- `hermod-server federation block DOMAIN` blocks a server. It says
  "Blocked DOMAIN. Its requests are refused and none are sent to it. A
  running server follows within seconds."
- `hermod-server federation allow DOMAIN` allows a server when the mode
  is `"allowlist"`. If the server is blocked in the config file or the
  block file, it says so: take it out there too.
- `hermod-server federation unblock DOMAIN` undoes `block` or `allow`
  for a server. It cannot undo a block in the config file or the block
  file, and says where the block is.
- `hermod-server federation forget DOMAIN` deletes what is kept of a
  server: its discovery document, when it was seen and its request
  counts. Its place on the lists stays. The next time the two servers
  talk, it counts as a new server.

- `hermod-server federation block-account ADDRESS` cuts one account
  on another server off from yours, such as `kim@example.net`. Your
  server drops the contact requests and channel invites that account
  leaves for your people, and answers its server as if they were left.
  The account opens no conversation your server hosts, and leaves the
  ones it has open: its app is told "DOMAIN has blocked your account.",
  with your server's domain. Your own people cannot send that account
  a contact request or a channel invite either: their app is told "Your
  server does not talk to ADDRESS." The rest of its server is not
  affected. The command says "Blocked ADDRESS. Its notes to this
  server's people are dropped, theirs to it are refused, and it opens
  no conversation this server hosts. The rest of its server is not
  affected."

  Two things the block does not do, and why:

  - The account can still be in conversations that other servers host
    with your people. A server is not told who else is in a
    conversation that another server hosts: only the hosting server
    knows. Your server therefore cannot pick that account's messages
    out. The channel's staff can ban the account there, each of your
    people can leave or mute it, and `federation block DOMAIN` cuts off
    its whole server, conversations hosted there included.
  - The account's server can still look up your people's public keys
    and profiles. A lookup does not say who asks, so that servers do
    not learn who looks up whom, and your server cannot tell that
    account's lookups from anyone else's on its server. What a lookup
    gives lets nobody reach your people: the account's requests and
    invites are dropped all the same.
- `hermod-server federation unblock-account ADDRESS` undoes that. It
  says "Unblocked ADDRESS."

A running server follows each of these within 5 seconds, without a
restart. Changes to `mode`, `allow` and `block` in the config file need
a restart. The block file does not: the server reads it again within 5
seconds of a change.

`hermod-server federation list` shows, one on each line:

- Whether federation is on, and with which servers.
- Each signing key: "signs now", "signs from TIME", "replaced",
  "expired" or "revoked", until when it is published, when it was made
  and its fingerprint.
- Each server yours has talked to: allowed or blocked and where, when it
  was first and last seen, its key ids, and this hour's requests from it,
  to it and refused for being over the limit.
- Each server on a list that yours has never talked to.
- "Blocked accounts:" and the accounts on other servers that you cut
  off, if there are any.

### Pairing with another server

Two servers can put each other on their allow lists with a pairing
ticket. Neither operator edits a list or types the other's domain into
`federation allow`. Pairing needs federation on at both servers. A
server whose federation is off makes no pairing ticket and takes none.

Pairing changes the allow lists and nothing else. With
`mode = "allowlist"` the two servers talk to each other from then on.
With `mode = "open"` your server already talks to every server that is
not blocked, and the entry matters only if you change the mode later.

One operator makes the ticket and the other uses it:

1. On the first server, run `hermod-server federation pair create`.
   It prints the ticket on a line of its own, such as
   `hermod-pair:example.org#AAECAwQFBgcICQoLDA0ODw`, and then "That is
   pairing ticket number 1. It pairs one server with example.org, and
   it ends at 2026-12-12 14:30 UTC." The ticket lasts 30 minutes.
   `--minutes N` sets another length, from 1 to 1440. An Owner can make
   a ticket in an app instead, in the server's settings.
2. Give the ticket to the other server's operator in a way you trust.
   Whoever holds it can pair one server with yours until it ends.
3. On the second server, the operator runs
   `hermod-server federation pair use`, and types or pastes the
   ticket and presses Enter. The command reads the ticket from standard
   input, so that it is never on a command line or in the shell's
   history. At a terminal the ticket is not shown as it is typed. A
   script pipes it in. The command says "Paired with
   example.org. Each server is on the other's allow list. A running
   server follows within seconds."

What happens between the servers:

- The second server sends the first a signed request with the ticket.
  The signature proves the second server's domain, as for every request
  between servers.
- The first server compares the ticket with the hashes it keeps. It
  uses the ticket up, puts the second server on its allow list at once,
  and writes the pairing to the record of what the staff did. Owners
  who are logged in are told "example.net used a pairing ticket: it is
  on this server's allow list. The pairing is complete when example.net
  has checked this server's answer." The first server is not told
  whether the second one took its answer, so the message says only
  what the first server did.
- The first server signs its answer. The second server checks that
  signature against the keys the first server publishes, and only then
  puts the first server on its own allow list and writes the pairing to
  its record. Both domains are proven before either list changes.

A ticket pairs one server, once. The first server keeps only the
ticket's hash, when it ends, and who made it. It cannot show a ticket
again. Tickets are never written to the log.

Pairing keeps the other server on the same list as
`federation allow DOMAIN` does, so `federation list` shows a paired
server as "allowed with the command line".

A pairing request is the one request your server takes from a server
that is not on its allow list, and only while a pairing ticket is open.
While none is open, such a server is refused with "this server does not
talk to yours" before your server fetches anything from it.

What the second operator is told when the pairing fails, after "The
pairing failed:" and before "Nothing changed on this server.":

- "example.org refused: that pairing ticket has expired": ask for a new
  ticket.
- "example.org refused: that pairing ticket was used before": it paired
  a server already.
- "example.org refused: not a pairing ticket this server made": the
  ticket was revoked, or it is from another server, and the first
  server already talks to yours.
- "example.org refused: this server does not talk to yours": the first
  server blocks yours, or the ticket is not one it made, or the ticket
  ended or was revoked and no other ticket is open there. Check that
  you typed the whole ticket. A server that is not on the first
  server's allow list is told no more than this: the first server looks
  at the ticket before it fetches anything of the sender, so that a
  server without a ticket cannot tell whether one is open.
- "the answer of example.org was not signed as it must be": the answer
  did not prove the other server. Nothing is on your allow list.

Pairing lifts no block. A server that blocks the other is not paired
with it: the first server refuses a blocked server's request, and
`federation pair use` says "DOMAIN is blocked on this server, and
pairing lifts no block." Take the block away first.

If the first server took the ticket and its answer was lost on the way,
the first server lists the second and the second does not list the
first. The record on the first server shows the pairing. On the second
server, run `hermod-server federation allow DOMAIN`, or ask for a new
ticket.

- `hermod-server federation pair list` lists the tickets that still
  pair a server: each one's number, who made it and when, and when it
  ends. It says "There are no open pairing tickets." when there are
  none.
- `hermod-server federation pair revoke ID` revokes a ticket that has
  not been used, by its number. It says "Revoked pairing ticket number
  ID."
- To undo a pairing, run `hermod-server federation unblock DOMAIN` on
  each server, which takes the other off the allow list, or
  `federation block DOMAIN`.

A server has at most 100 open pairing tickets. `audit list` shows who
made each ticket, who revoked one, and each pairing with the other
server's domain.

### Checking that two servers accept each other

```sh
hermod-server federation ping example.net
```

Your server must be running: the other server checks the request against
your discovery document. The command sends one signed request and checks
the answer. It says "example.net answered in N ms. It runs SERVER and
accepted this server's key ID." When it fails, it says "The ping failed:"
and why. [Troubleshooting](troubleshooting.md#another-server-refuses-yours)
lists the reasons.

### What the log says

A request from another server that your server refuses is logged at the
`info` level as "refused a request from another server", with the
server's domain and the reason. The log never holds what a request
carried.

The links are logged at the `info` level, each with the other server's
domain: "another server opened its link" and "another server's link
closed" for a server whose people have conversations on yours, "opened
a link to another server" and "the link to another server closed" for
a server that hosts conversations your people are in. A closed link
says why, such as "it closed", "it went quiet" or "it named an account
that is not its own". "dropped items held for a server that could not
be reached" gives the server and how many. The log never names a
conversation or an account for any of this.

A server that keeps sending past its limits on its link is logged at
the `warn` level: "closed the link of a server that kept sending past
its limits; it may open another after that long", with the domain and
the seconds. A server that keeps sending audio past the limit is logged
at the `warn` level as "closed the voice link of a server that kept
sending audio past its limits; it may open a link again after that
long". A server that hosts conversations for your people and
sends more than `hub_events_per_second` or `hub_kilobytes_per_second`
allow is logged at the `warn` level too: "closed the link to a server
that hosts conversations; trying again in a minute", with the domain
and which limit it was. See
[configuration](configuration.md#federationlimits). "a report was passed on to another server" and "another
server passed on a report" are logged at the `info` level with the
other server's domain, and never with what the report says or whom it
names.

## Limits

So that one account, or a flood of connections, cannot take the server
down for everyone, the server keeps limits. All are counted in memory
only, record nothing about who did what, and start over when the server
restarts. The ones that depend on the server's size are in
[`[limits]`](configuration.md#limits); the rest are fixed.

- **Waiting to go out**: 8 MiB to one connection and 256 MiB to all
  together. A connection past its share, or the one with the most waiting
  when the total runs out, is closed at once; its app reconnects and
  catches up.
- **New QUIC connections**: a Retry first; at most 16 not yet logged in
  per address and 256 in all; 15 seconds to log in.
- **Connections**: 20 per account, and 500 open conversations per
  connection.
- **Anything sent**: 600 messages a minute per account, from all its
  connections together. Audio: 150 packets a second after a burst of
  200, also per account. Each account's talks are also held to the
  packets and the sound that the `[talk]` settings allow.
- **Logging in and signing up**: 10 tries a minute per address (an IPv6
  /64), and 30 per IPv6 /48. After 10 wrong passwords for one name from
  one address within 15 minutes, that name cannot log in with a password
  from there until the 15 minutes are over. From everywhere together, a
  name may be tried 20 times, then once every 30 seconds: guesses spread
  over many addresses come slowly, but nobody can lock someone else out.
  Addresses the name logged in from in the last 30 days are not slowed,
  and saved logins on devices keep working. Second-factor codes count
  toward the same limits, and three wrong ones end a login.
- **Contact requests and channel invites**: from one account to one
  other, 20, then 6 a minute; in all, 100, then 60 a minute. An account
  may block 500 people and servers.
- **Text messages**: 30 a minute per account.
- **Nudges**: one every 5 seconds per account, and one a minute to a
  channel.
- **History requests**: 120 a minute, in bursts of up to 600.
- **Removing stored items, or changing a history setting**: 60 a minute,
  in bursts of up to 300.
- **Stored history**: 64 MiB an hour per account, in bursts of up to
  16 MiB. Past that, nothing more is stored.
- **Group changes**: 30 a minute per account; each room keeps its last 64.
- **Reports**: 10 an hour per account.
- **Channels**: besides `[channels] per_account` for public channels and
  `[channels] private_per_account` for invite-only ones, at most 100
  channels created in all per account, staff aside.
- **Other servers**, with federation on: 20 signed requests a second from
  one server, after a burst of 200; 600 lookups of accounts and public
  channels a minute; 60 contact requests and channel invites a minute,
  and 6 a minute from one of its accounts. A server gets a quarter of
  each during the first day your server has to do with it; see
  [`[federation.limits]`](configuration.md#federationlimits). A request is
  at most 1 MiB, and asks about at most 32 accounts. Your server fetches the discovery documents of at most 5
  servers it has never seen a second, after a burst of 50, and fetches a
  server's document again for a key it does not know at most once a
  minute.
- **Push**: a device's request for push in a conversation lasts 30 days
  unless renewed, and one account may make 600 an hour. 32 pushes at
  once, and 10 a second to one push host after a burst of 100. Push
  addresses must be `https` on public addresses.

## What a server needs

The defaults suit a few thousand people on a small machine: 2 cores and
2 GB of memory. What grows with a server:

- **Bandwidth, mostly.** Audio at standard quality in 10 ms packets is
  about 113 kbit/s for each person listening to someone talk, with all
  overheads, and about 137 kbit/s at high quality. The server sends
  each listener their own copy, so one person talking at standard
  quality in a channel of 500 sends about 56 Mbit/s. Outgoing bandwidth
  is usually the first limit reached; CPU and memory barely move with
  audio. Two settings under `[talk]`, which Owners also change in the
  apps, lower it. With `packet_ms = 20`, standard quality is about
  68 kbit/s for each listener and high quality about 92 kbit/s, so the
  channel of 500 takes about 34 Mbit/s, and voice is heard 10 ms later.
  With `packet_ms = 40`, standard quality is about 46 kbit/s and voice
  is heard 30 ms later; high quality stays in 20 ms packets. An app
  whose connection does badly sends longer packets by itself, unless
  its person chose a length. A lower `quality` lowers it further: at
  `low`, a talk is about 39 kbit/s for each listener with all
  overheads, at `ultra-low` about 11 kbit/s and at `minimal` about
  6 kbit/s. `medium` is about 54 kbit/s, more than standard quality
  in 40 ms packets: each of its packets carries the one before it
  too. [Configuration](configuration.md) has the table.
- **Memory.** Each connection costs little while it keeps up. What can
  grow is what waits to go out to slow clients, which
  `total_send_queue_mb` caps. Keep that well under the service's memory
  limit, `MemoryMax`, 1 GiB as shipped.
- **Logins.** The slow part of checking a password (Argon2id) runs on the
  person's device: an OPAQUE login costs the server a few elliptic-curve
  operations.
- **Open files.** One per connection; the service allows 65,536.
- **Disk.** Stored history, up to `voice_total_mb` and `text_total_mb`
  together, and accounts and groups. Put the database on an SSD. It writes
  on logins, contact and channel changes, group changes and stored
  history, never for live audio.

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

and in the service, with `sudo systemctl edit hermod`:

```ini
[Service]
MemoryMax=6G
TasksMax=4096
LimitNOFILE=262144
```

The push limits matter most when one push service, such as the one most
Android phones use, carries most of the server's notifications: a big
channel going live sends one push for each phone that asked for it.

A large channel also moves its encryption tree around. The tree grows
by about 570 bytes for each member device, to about 1.1 MB at 2,000.
Each change to who is in the channel sends the server the whole new
tree, and each device that joins fetches it, both in parts of 256 KiB.
The server keeps one tree for each channel, of at most 4 MiB: about
7,300 member devices. Past that, people can still leave or be taken
out, and no one new can join until the tree fits again.
