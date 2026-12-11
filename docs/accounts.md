# Accounts, sign-ups and staff

Admins decide who gets an account on the server; moderators handle
reports and channels. That is all: no command, page or menu lets any of
the server's staff, or anyone, see someone else's contacts or channels,
join their conversations or listen in, because the server does not have
that to show. See
[Privacy for operators](privacy-for-operators.md).

Every command on this page works whether the server is running or not.
Run them as the server's own user (see [the heimdall user](install.md#the-heimdall-user-and-file-locations)):

```sh
sudo -u heimdall heimdall-server user list
```

A running server checks its open connections against the database every
30 seconds. So a password changed, or an account disabled or deleted, from
the command line ends that account's open connections within 30 seconds,
and staff roles given or taken show up in them within that time.

## Names and passwords

- Account names are 1 to 32 characters: letters and digits of any script
  and the usual ASCII punctuation, with no spaces and no `@`. A name is
  kept as typed and compared without regard to case, so `Kim` and `kim`
  are one account. A person's address is their name, `@`, and the
  server's domain: `kim@example.org`.
- Passwords are 8 to 256 characters.
- Passwords are checked with OPAQUE (RFC 9807), so the server never sees
  them: it keeps only a record that it cannot guess passwords from. The
  apps, the web pages and `heimdall-server user add` and `user passwd`
  turn the password into that record themselves. How it works is in
  [logging in](../protocol/docs/login.md).
- The server has one OPAQUE key, made the first time it starts or an
  account is added, and kept in the database. No password works without
  it: back the database up (see [backups](operating.md#backups)).

## Sign-up modes

| Mode | Command | Who gets an account |
|------|---------|---------------------|
| Closed (the default) | `heimdall-server signups close` | Only those an admin creates with `user add`, and those with a server invite. |
| By approval | `heimdall-server signups require-approval` | Anyone can ask, on the sign-up page or from the apps, with a note to the admins. The account works once an admin approves it. |
| Open | `heimdall-server signups open` | Anyone can sign up and use the account at once. |

Admins can also change the mode on the `/admin` web page, from the
terminal clients (`server signups closed`, `approval` or `open`), and from
the desktop app's Admin menu.

Signing up works from the apps too, over the same connection they log in
on, with the same rules as the web page: the name checks and the limit on
sign-ups per address. So a server can run with its web pages off. The
apps check the password's length, as the server never sees it.

### Requests waiting for approval

Admins who are online hear about each request at once.

```sh
heimdall-server signups list
heimdall-server signups approve NAME
heimdall-server signups reject NAME
```

`signups list` shows the mode, then each waiting name with the note its
person wrote. The same is on the `/admin` web page, in the terminal
clients (`server`, `server approve NAME`, `server reject NAME`) and in the
desktop app's Admin menu.

## Bots

A program built on Heimdall, such as a bridge to another service or a
voice assistant, can ask for the bot label, saying what it
does and who runs it. The label shows only once an admin approves it; then
people see the account is a program, not a person. Admins who are online
hear about each request at once.

```sh
heimdall-server bots list
heimdall-server bots approve NAME
heimdall-server bots reject NAME
```

`bots list` shows the accounts with the bot label, then each request with
what it says the bot does. `bots reject` rejects a request, or removes
an account's bot label. The same is on the `/admin` web page, in the
terminal clients and in the desktop app's Admin menu. The account itself
can remove its label or withdraw its request at any time.

## Server invites

An invite lets someone sign up even when sign-ups are closed or need
approval: the account works at once.

```sh
heimdall-server invite create
heimdall-server invite create --uses 5 --days 30
heimdall-server invite list
heimdall-server invite revoke ID
```

- `invite create` creates one and shows its code and a link, this once. The
  server keeps only a hash of the code, with how many people it still lets
  in and when it ends. `--uses` is how many people it lets in (1 by
  default, at most 1,000); `--days` how long it lasts (`[invites] days`
  from the config by default, 7 unless changed; at most 365).
- `invite list` shows the unused invites, by number.
- `invite revoke ID` revokes one, by the number `invite list` shows.

The link looks like
`heimdall://invite?domain=example.org&code=CODE`, with
`&server=wss://...` added when `[server] websocket_url` is set. Pass it
on, or pass the code with the server's address. An invite works like
a password until it is used up, so send it privately.

Admins can create invites from the apps too (`server invite create
[PEOPLE] [DAYS]` in the terminal clients, and in the desktop app). With
`[invites] members = true` in the config every account can create them, for
one person each, lasting at most `[invites] days`, and with at most
`[invites] per_member` unused at once (5 by default).

## Owners, admins and moderators

```sh
heimdall-server user add yourname --owner
heimdall-server user make-owner NAME
heimdall-server user remove-owner NAME
heimdall-server user make-admin NAME
heimdall-server user remove-admin NAME
heimdall-server user make-moderator NAME
heimdall-server user remove-moderator NAME
```

The server's staff have one of three roles: Owner, Admin and Moderator.
Each role can do what the roles below it can.

Moderators keep order:

- read the reports people send, and dismiss each once it is dealt with
  (see [reports](#reports));
- list the server's channels: each public one's name, when it was made,
  its owners, how many accounts opened it in the last 30 days, how many
  connections are in it now (not counting invisible ones) and who is
  blocked from it. Never what is said in it;
- delete a channel for everyone: its conversation, history, rules and
  members are deleted, and those in it are told. A public channel's name
  can be used again afterwards, unless it is blocked;
- block an account from a channel: its connections there are removed at
  once, and it cannot open the channel again until a moderator lets it
  back in. The channel's own members still hold it in their encrypted
  group until one of the channel's staff bans it.

Admins also look after accounts:

- approve or reject sign-up requests;
- give accounts the bot label, after reading what each does;
- disable and enable accounts (disabling logs them out everywhere at once),
  but not an owner's: that is done here;
- block public channel names, so nobody can create a channel with that name
  (however it is written); a channel that has it already stays until it
  is deleted;
- create server invites for any number of people;
- send announcements and set the message of the day (see
  [announcements](operating.md#announcements-and-the-message-of-the-day)).

Owners also run the server itself:

- change the server's settings from an app: its name, the sign-up
  mode, the talk time limit for the whole server (up to ten minutes), how
  much history it keeps, the invite rules, how long announcements
  are kept, and the channel rules (who creates channels, how many, how big, and
  which everyone joins; see [`[channels]`](configuration.md#channels)).
  Each starts as the configuration file has it; what an owner sets is
  kept in the database and counts instead. The rest (the domain,
  addresses, certificates, storage, limits, logging, push) is set only in
  the configuration file;
- make accounts moderators or admins from the apps, or remove their role.
  Owners are made only here, on the server, and no owner's role is
  changed from the apps: remove their owner role here first;
- schedule a restart, or cancel it.

Staff do this from the apps' admin commands; admins and owners also on
the `/admin` web page and with `heimdall-server`. Deleting accounts,
resetting two-step verification and setting passwords are command-line only. A
role given or removed from the apps reaches the person's open apps at once;
one given or removed here, within 30 seconds. Each request is checked
against the account's role as it is then.

Staff hear what their role can act on: moderators and up are told of each
new report, admins and owners of sign-ups and bot requests.

### Channel staff

Being on the server's staff gives no power inside a channel's own
moderation, only the tools above. A channel's staff are on its signed
staff list, each with a role (Owner, Admin or Moderator), and sign what
they do with their own keys; see
[channel moderation](../protocol/docs/encryption.md#channel-moderation):

- a channel's **moderators** kick someone from the conversation, delete a
  text or voice message for everyone, nudge the whole channel and
  interrupt someone who is talking;
- its **admins** also ban people, change the channel's settings (talk
  time limit, history, voice quality, welcome message) and choose its
  moderators;
- its **owners** also choose its admins and owners, make it invite-only
  or public (which gives it a new key) and delete it for everyone.

Nobody acts on someone with a higher role: the server refuses a kick of,
or an interruption of, someone higher on the staff list than the one who
signed, and rules that ban someone higher than their signer do not count.
Every staff list keeps at least one owner. Those on a staff list from
before roles existed are owners.

### Reports

Anyone with an account can report someone to the server's moderators,
from the apps: whom it is about (their full address), where it happened,
what they say happened, and, if they like, a copy of what was said. The
copy is plain text the reporter typed or copied, never the signed
message, so a report proves nothing outside the server. One account may
send ten reports an hour.

Reports are kept in the database until a moderator dismisses one, at most
the newest 1,000. The server never logs what a report says, nor who sent
it or whom it is about.

## Account commands

| Command | What it does |
|---------|--------------|
| `user add NAME [--admin] [--owner] [--moderator]` | Creates an account, asking for its password twice. `--admin` makes it an admin; `--owner` the server's owner, and an admin; `--moderator` a moderator. |
| `user passwd NAME` | Sets a new password, asking for it twice, and logs out the account's browsers and devices. |
| `user list` | Lists accounts, marking owners, admins, moderators and disabled ones. |
| `user make-owner NAME` | Makes the account an owner of the server, and an admin. |
| `user remove-owner NAME` | Removes the owner role; it stays an admin. |
| `user make-admin NAME` | Makes the account an admin. |
| `user remove-admin NAME` | Removes the admin role, unless it is an owner. |
| `user make-moderator NAME` | Makes the account a moderator. |
| `user remove-moderator NAME` | Removes the moderator role; an admin or owner stays one. |
| `user disable NAME` | Stops the account logging in, without deleting it, and logs out its devices. |
| `user enable NAME` | Lets a disabled account log in again. |
| `user delete NAME` | Deletes the account, its keys, saved data and inbox. |
| `user second-factor-off NAME` | Turns off the account's authenticator app, passkeys and backup codes. |
| `user logout NAME` | Logs the account out of the web pages in every browser. Its apps stay logged in. |
| `user logout NAME --everywhere` | Logs the account out of the web pages, its devices and apps, and ends its open connections, without disabling it. |
| `user logout --everyone` | Logs everyone out of the web pages. Apps stay logged in. |
| `user logout --everyone --everywhere` | Logs everyone out everywhere: browsers, devices, apps let in through OAuth, unused login links and open connections. Everyone logs in again. |

Web logins are random tokens the server keeps (hashed) in its database,
not cookies signed with a secret, so there is no cookie secret to change
after a break-in: `user logout --everyone` ends every web login at once,
and `--everywhere` ends every other login too. Browsers notice at their
next page; connections already open end within 30 seconds.

`user add` and `user passwd` take `--password-stdin` to read the password
from the first line of standard input instead of asking, for scripts. The
password still stays in this program, which makes the OPAQUE record
itself. Avoid putting a password in a command line or a shell history; for
example, read it from a file only you can read:

```sh
sudo -u heimdall heimdall-server user add kim --password-stdin < kim-password.txt
```

### Accounts from before OPAQUE

Accounts made before the server checked passwords with OPAQUE have no
OPAQUE record, and cannot log in with a password until an admin sets one
again with `user passwd NAME`. Logins saved on their devices keep working.

## Two-step verification and resetting it

People turn on an authenticator app (TOTP), add passkeys and create backup
codes themselves, on the account web page or in the apps. Ten backup codes
are created when the first of these is turned on, and each works once.
Details are in [logging in](../protocol/docs/login.md#second-factors).

Someone who has lost their authenticator app, their passkeys and their
backup codes can be let back in:

```sh
heimdall-server user second-factor-off NAME
```

They then log in with their password alone, and can turn two-step
verification on again. Make sure it really is them asking before you do this.

## What people do for themselves

From the apps, and on the account web page, people:

- change their password (their other devices and browsers are logged
  out; the one they are on stays);
- list the devices and browsers logged in to their account, and log out
  any of them;
- turn an authenticator app on or off, create new backup codes, and remove
  passkeys (passkeys are added on the web page);
- approve a browser by the code its "log in with the app" page shows.

Linking devices, recovery keys and changing an account's encryption keys
happen between a person's own devices; the server only passes encrypted data
along. See the client documentation, and
[devices and recovery](../protocol/docs/encryption.md#devices-and-recovery).
