# Accounts and staff

Admins decide who gets an account on the server, and moderators handle
reports and channels. No command, page or menu lets the server's staff,
or anyone else, see someone's contacts or channels, join their
conversations or listen in: the server does not have that to show. See
[Privacy for operators](privacy-for-operators.md).

## Running the commands

Every command on this page works whether the server is running or not.
Run them as the server's own user (see
[the heimdall user](install.md#the-heimdall-user-and-where-files-go)):

```sh
sudo -u heimdall heimdall-server user list
```

A running server checks its open connections against the database every
30 seconds. A password changed, or an account disabled or deleted, from
the command line ends that account's open connections within 30 seconds,
and a server role given or taken reaches its open apps within that time.
Those connections are told "You were logged out: the account was disabled
or deleted, its password was changed, or an admin logged you out. Log in
again."

## Names and passwords

- An account name is 1 to 32 characters: letters and digits of any
  script and the usual punctuation, with no spaces and no `@`. A name is
  kept as typed and compared without regard to case, so `Kim` and `kim`
  are one account. A person's address is their name, `@`, and the
  server's domain: `kim@example.org`. The name Echo is kept for the apps'
  test contact.
- A password is 8 to 256 characters.
- Passwords are checked with OPAQUE (RFC 9807), so the server never sees
  them. It keeps only a record that it cannot guess passwords from. The
  apps, the web pages and `heimdall-server user add` and `user passwd` turn
  the password into that record themselves. How it works is in
  [logging in](../protocol/docs/login.md).
- The server has one OPAQUE key, made the first time it starts or an
  account is added, and kept in the database. No password works without
  it, so back the database up; see [backups](operating.md#backups).

## Sign-ups

Who can sign up is one of three modes. It is **Closed** to start with.

| Mode | Command | Who gets an account |
|------|---------|---------------------|
| Closed | `heimdall-server signups close` | Only those an admin creates with `user add`, and those with a server invite. |
| By approval | `heimdall-server signups require-approval` | Anyone can ask, on the sign-up page or in the apps, with a note to the admins. The account works once an admin approves it. |
| Open | `heimdall-server signups open` | Anyone can sign up and use the account at once. |

Each command answers with the new mode, such as "Sign-ups: closed: only
admins create accounts, or people with an invite."

Owners can also change the mode in the apps' **Server settings**, and in
**Who can sign up** on the `/admin` web page. Admins see the mode there,
with "Only server owners can change this."

Signing up works in the apps too, over the same connection they log in
on, with the same rules as the web page: the name rules and the limit on
sign-ups per address. A server can run with its web pages off. The apps
check the password's length, since the server never sees it.

### Requests waiting for approval

Admins and owners who are online hear about each request at once.

```sh
heimdall-server signups list
heimdall-server signups approve NAME
heimdall-server signups reject NAME
```

`signups list` shows the mode, then each waiting name, as "Kim is
waiting, and wrote: NOTE", or "No requests waiting." The same requests are
under **Waiting for approval** on the `/admin` web page, with **Approve**
and **Reject** for each, and in the apps.

## Server invites

An invite lets someone sign up even when sign-ups are closed or need
approval, and their account works at once.

```sh
heimdall-server invite create
heimdall-server invite create --uses 5 --days 30
heimdall-server invite list
heimdall-server invite revoke ID
```

- `invite create` creates an invite and shows its code and link this
  once: "Save it now; it is not shown again." The server keeps only a hash
  of the code, with how many people it still lets in and when it ends.
  `--uses` is how many people it lets in, 1 to start with, at most 1,000.
  `--days` is how long it lasts, from 1 to 365; without it, the invite
  lasts as `[invites] days` says, 7 to start with, or as an owner set it.
- `invite list` shows the unused invites, each with its number, the uses
  left and used, when it ends and who created it ("the command line" for
  these), or "No unused invites."
- `invite revoke ID` revokes one, by the number `invite list` shows.

The link looks like `heimdall://invite?domain=example.org&code=CODE`, with
`&server=` and the WebSocket address added when `[server] websocket_url`
is set. Pass on the link, or the code with the server's address. An
invite works like a password until it is used up, so send it privately.

Admins can create invites from the apps too, for any number of people. If
`[invites] members` is on (it is off to start with), every account can
create them, each for one person, lasting at most `[invites] days`, with
at most `[invites] per_member` unused at once, 5 to start with. See
[`[invites]`](configuration.md#invites).

## Bots

A program built on Heimdall, such as a bridge to another service or a
voice assistant, can ask for the bot label, saying what it does and who
runs it. The label shows only once an admin approves it; people then see
that the account is a program, not a person. Admins and owners who are
online hear about each request at once.

```sh
heimdall-server bots list
heimdall-server bots approve NAME
heimdall-server bots reject NAME
```

- `bots list` shows the accounts with the bot label, then each request as
  "NAME asks for the bot label: WHAT IT DOES".
- `bots approve NAME` gives the label: "NAME now has the bot label."
- `bots reject NAME` rejects a request, or removes an account's label:
  "NAME does not have the bot label."

The same is under **Bot requests** on the `/admin` web page, with
**Approve NAME as a bot** and **Reject NAME as a bot**, and **Remove bot
label from NAME** under **Accounts**, and in the apps. The account itself
can remove its label or withdraw its request at any time.

## Server roles

The server's staff each have one of three roles: **Owner**, **Admin** and
**Moderator**. Each role can do everything the roles below it can. Staff
act from the apps: **Server staff** in the Android app, the **Admin** menu
in the desktop app, and the `server` commands in the terminal apps. Admins
and owners also have the `/admin` web page, and whoever runs the server
has the commands here.

Moderators keep order:

- Read the reports people send, and dismiss each one when it is dealt
  with; see [reports](#reports).
- List the server's channels: each public one's name, when it was
  created, its owners, how many accounts opened it in the last 30 days,
  how many connections are in it now (not counting invisible ones), and
  who is blocked from it. Never what is said in it.
- **Delete channel**: its conversation, history, rules and members are
  deleted for everyone, and those in it are told. A public channel's name
  can be used again afterward, unless it is blocked.
- Block an account from a channel: its connections there are removed at
  once, and it cannot open the channel again until a moderator lets it
  back in. The channel's own members still hold it in their encrypted
  group until one of the channel's staff bans it.

Admins also look after accounts:

- Approve or reject sign-up requests.
- Approve or reject bot requests, and remove bot labels.
- Disable and enable accounts. Disabling logs the account out everywhere
  at once. Nobody can disable their own account this way, and an owner
  can be disabled only with `heimdall-server user disable`.
- Block public channel names, so nobody can create a channel with that
  name, however it is written. A channel that has the name already stays
  until it is deleted.
- Create server invites for any number of people.
- Send announcements and set the message of the day; see
  [announcements](operating.md#announcements-and-the-message-of-the-day).

Owners also run the server itself:

- Change the server's settings from the apps, in **Server settings**: its
  name, who can sign up, the talk time limit for the whole server (at
  most ten minutes), the history kept per conversation, the invite rules,
  how long announcements are kept, and the channel rules. Each starts as
  the config file has it; see
  [what owners change from the apps](configuration.md#what-owners-change-from-the-apps).
- Make accounts moderators or admins from the apps, or take their role
  away. Owners are made only with `heimdall-server`, and an owner's role
  cannot be changed from the apps: take away their owner role here first.
- Schedule a restart, or cancel it; see
  [restarting with a warning](operating.md#restarting-with-a-warning).

Deleting accounts, setting passwords, turning off two-step verification
and logging people out are done only with `heimdall-server`. A role given
or taken from the apps reaches the person's open apps at once; one given or
taken here, within 30 seconds. Each request is checked against the
account's role at that moment. Someone without the role is told, for
example, "Only server owners can do that."

Staff hear what their role can act on: moderators and up hear of each new
report, admins and owners of sign-up and bot requests.

### Channel staff

Being on the server's staff gives no power inside a channel, only the
tools above. A channel's staff are on its signed staff list, each as its
**Owner**, **Admin** or **Moderator**, and sign what they do with their
own keys; see [channel moderation](../protocol/docs/encryption.md#channel-moderation).

- A channel's moderators kick someone from the conversation, delete a
  text or voice message for everyone, nudge the whole channel, and
  interrupt someone who is talking.
- Its admins also ban people, change the channel's settings (its talk time
  limit, history, voice quality and welcome message) and choose its
  moderators.
- Its owners also choose its admins and owners, make it invite-only or
  public, which gives it a new key, and **Delete channel** for everyone.

Nobody acts on someone with a higher role: the server refuses a kick, or
an interruption, of someone higher on the staff list than the one who
signed it, and rules that ban someone higher than their signer do not
count. Every staff list keeps at least one owner.

### Reports

Anyone with an account can report someone to the server's moderators from
the apps: whom it is about (their full address), where it happened, what
they say happened, and if they like, a copy of what was said. The copy is
plain text the reporter typed or copied, never the signed message, so a
report proves nothing outside the server. One account may send ten
reports an hour.

Reports are kept in the database until a moderator dismisses them, at
most the newest 1,000. The server never logs what a report says, who sent
it or whom it is about.

Moderators read and dismiss reports in the apps. An operator can do the
same from the command line:

- `heimdall-server report list` shows the reports that wait, oldest
  first, one on each line: its number, when it was made, who reported
  whom, where and why, and what was quoted.
- `heimdall-server report dismiss ID` deletes one. It says "Report ID
  dismissed."

#### Reports and other servers

With [federation](operating.md#federation) on, a report can be about
someone on another server, or about something that happened in a
conversation another server hosts. The report still goes to your
server's moderators only. The reporter chooses in the app whether your
moderators may pass it on to the moderators of that server, and whether
their own address may go with it. Passing on is allowed to start with,
and the reporter's address is left out to start with.

`report list` ends such a report with one of these:

- "example.net is another server; the reporter allows passing it on,
  without their name."
- "example.net is another server; the reporter allows passing it on,
  with their name."
- "example.net is another server; the reporter does not allow passing
  it on."
- "Passed on to example.net."

A moderator passes a report on from the apps, or you run
`heimdall-server report forward ID` while the server is running. It
goes to the server the reported person is on. If that person is on
your server, it goes to the server that hosts the conversation. The
command says "Passed report ID on to example.net, without the
reporter's name." or "with the reporter's name." It refuses when the
reporter did not allow it, when the report was passed on before, and
when the report is about nobody and no conversation on another server.

What crosses is the reported person's address, what the reporter says
happened, the copy of what was said if there is one, and when the
report was made. The reporter's address crosses only if they chose
that. The conversation is named only to the server that hosts it, and
a public channel on your server by its name. A report never carries a
signed message, so it proves nothing on the other server either.

A report that another server passed on to yours is in the same list.
`report list` says "someone on example.net, who is not named," in
place of the reporter when the address was left out, and ends the line
with "Passed on by example.net." When that server passed on more than
one report about the same person on the same day, the later ones say
how many came before and "together they count as one", so that one
server cannot make a person look reported by many. Your server takes a
report from another server only about one of your accounts or a
conversation your server hosts, and at most
[`reports_per_hour`](configuration.md#federationlimits) from each
server. A report that was passed on to your server is not passed on
again.

When you do not want a report passed on, or it was not allowed, you can
still act on your own server: `heimdall-server federation block-account
ADDRESS` cuts one account on another server off, and
`heimdall-server federation block DOMAIN` its whole server. See
[which servers yours talks to](operating.md#which-servers-yours-talks-to).

## Account commands

Every `heimdall-server user` command:

- `user add NAME`: creates an account, asking for its password twice
  ("New password:", then "Confirm password:"). Add `--owner` to make it
  an owner, and so an admin; `--admin` to make it an admin; or
  `--moderator` to make it a moderator, which cannot go with the other
  two. It answers "Created NAME." with the role, such as "Created Kim, the
  server's owner."
- `user passwd NAME`: sets a new password, asking for it twice, and logs
  out the account's browsers and devices. Accounts made before passwords
  were checked with OPAQUE need this once before they can log in with a
  password; logins kept on their devices go on working.
- `user list`: lists the accounts, one a line, with its role and
  "disabled" in brackets, such as "Kim (owner)". With none: "No accounts
  yet. Add one with: heimdall-server user add NAME".
- `user make-owner NAME`: makes the account an owner, and an admin.
- `user remove-owner NAME`: takes away the owner role; the account stays
  an admin.
- `user make-admin NAME`: makes the account an admin.
- `user remove-admin NAME`: takes away the admin role. It refuses an
  owner: "remove their owner role first with user remove-owner".
- `user make-moderator NAME`: makes the account a moderator.
- `user remove-moderator NAME`: takes away the moderator role. An admin or
  owner stays one.
- `user disable NAME`: stops the account logging in, without deleting it,
  and logs out its devices. This works on owners too.
- `user enable NAME`: lets a disabled account log in again.
- `user delete NAME`: deletes the account, its keys, its saved data and
  its inbox. This cannot be undone.
- `user second-factor-off NAME`: turns off the account's authenticator
  app, passkeys and backup codes; see
  [two-step verification](#two-step-verification).
- `user logout NAME`: logs the account out of the web pages in every
  browser. Its apps stay logged in.
- `user logout NAME --everywhere`: logs the account out of the web pages,
  its devices and apps, and ends its open connections, without disabling
  it.
- `user logout --everyone`: logs everyone out of the web pages. Apps stay
  logged in.
- `user logout --everyone --everywhere`: logs everyone out everywhere:
  browsers, devices, apps let in through OAuth, unused login links and
  open connections. Everyone logs in again.

A command given a name with no account answers "No account named NAME."

Web logins are random tokens the server keeps, hashed, in its database,
not cookies signed with a secret, so there is no cookie secret to change
after a break-in: `user logout --everyone` ends every web login at once,
and `--everywhere` ends every other login too. Browsers notice at their
next page; connections already open end within 30 seconds.

`user add` and `user passwd` take `--password-stdin`, to read the password
from the first line of standard input instead of asking, for scripts. The
password still stays in this program, which makes the OPAQUE record
itself. Keep passwords out of command lines and shell history; for
example, read it from a file only you can read:

```sh
sudo -u heimdall heimdall-server user add kim --password-stdin < kim-password.txt
```

## Two-step verification

People turn on an authenticator app, add passkeys and create backup codes
themselves, under **Login security** on the account web page or in the
apps. Ten backup codes are created when the first of these is turned on,
and each works once. Details are in
[logging in](../protocol/docs/login.md#second-factors).

Someone who has lost their authenticator app, their passkeys and their
backup codes can be let back in:

```sh
heimdall-server user second-factor-off NAME
```

It answers "Turned off the authenticator app, passkeys and backup codes
of NAME. They log in with their password alone until they turn them on
again." Make sure it really is that person asking before you do this.

## What people do for themselves

In the apps, and on the account web page, people:

- Change their password. Their other devices and browsers are logged
  out; the one they are on stays.
- List the devices and browsers logged in to their account, and **Log
  out** any of them.
- Turn an authenticator app on or off, create new backup codes, and
  remove passkeys. Passkeys are added on the web page.
- Approve a browser by the code its **Log in with the app** page shows.
- Create server invites, if `[invites] members` lets them.
- Block a person, or everyone on another server, in the apps. The
  server then drops that person's contact requests and channel invites.
  It keeps the list to do so, and does not tell the people blocked.

Linking devices, the recovery key and changing an account's encryption
keys happen between a person's own devices; the server only passes
encrypted data along. See the apps' guides, and
[devices and recovery](../protocol/docs/encryption.md#devices-and-recovery).
