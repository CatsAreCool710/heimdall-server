# Accounts and staff

Admins decide who gets an account on the server, and Moderators handle
reports and channels. No command, page or menu lets the server's staff,
or anyone else, see someone's contacts or channels, join their
conversations or listen in: the server does not have that to show. See
[Privacy for operators](privacy-for-operators.md).

## Staying connected

When the Owner offers a handoff or names a successor, the server sends
the signed offer to the candidate's connected first-party devices. It
checks the current account lifetime and identity for live delivery and
again at login. A former candidate cannot use an old offer after their
last admitted device leaves. The Owner receives the lapse in the same
ordered notice queue used for other channel changes.

For an old group awaiting adoption, an existing device signs a
separate opening claim using its saved membership key. The server
checks the frozen position, account lifetime and current permission
to open the room. An older confirmed epoch counts toward keeping
the room, but only the current epoch can be adopted. A normal
login, a new enrollment and an unused invitation leave the
30-day retirement deadline in place.

An existing member at the frozen epoch can resolve the credentials
from its saved group. The host asks each remote member's home for
the account that existed at upgrade. The home checks the original
room credential and the prior follow. The host checks the current
signed device list and key log or the signed account ending. If a
home is offline or the evidence conflicts, adoption waits. Opening
a new account with the same name and key cannot claim an old place.

The device keeps the original host beside a pending signed departure
in its encrypted store. Reconnecting can finish delivery even if the
channel is already gone from the account's list. Only a receipt for
that exact signature from the same host clears the queue entry.

Each open channel has its own device proof. Leaving it clears that
proof without disturbing the device's other channels. On disconnect
the device must authenticate again for every room.

The one-minute room proof expires even while a device stays
connected. The host asks an idle device for proof again when
the room changes. Only devices that already confirmed their
place get this prompt. A new proof and state check are needed
before a nomination. The configured open-room limit also bounds
the number of separate challenges and proofs on a connection.
The first state check records the device's epoch for live delivery.
If another member changes the group immediately, the device can
receive that commit and check the same signed record on replay.

During a long turn the device renews its proof before the old
one expires. The server rechecks its place and permission to
speak. A missed deadline cuts off audio and discards the unfinished
recording. The device needs a fresh press to speak again.

A join or other group change during speech ends the turn. The
server stops relaying the old audio before advancing the epoch
and drops the unfinished recording. Both the speaker and listeners
get the end of the turn before the change. After checking the new
group the speaker can press again.

## Confirming a contact

The recipient proves its device before opening the conversation.
The host checks the invitation and acceptance for this exact pair
of accounts, room and generation. Both accounts can recover the
same signed confirmation. A later connection must authenticate
again. Knowing the room key alone cannot open a confirmed contact
or retrieve its history.

## Following a channel move

The device that moves a channel must hold a place in the current
group. A pending removal or a device the new rules would exclude
stops the move. Remove those devices in the old group first.

The host drops the old tree and joining material when it accepts
the move. A device from the final group can fetch missed changes
after proving its current keys. Each change lasts at most 30 days
from acceptance, with at most 64 changes in total. The host keeps
a digest for each eligible reader until the last change expires.
The sealed move note can stay for 90 days. A device too far behind
needs a new invitation or a public join. The old room cannot send.

The server prunes the replay window each time it accepts a change
and during scheduled cleanup. The receipt for a committed change
expires with its replay record. A move never restarts either clock.

## Leaving a channel

Only an Owner's current group device can see eligible handover
names. If the app asks to delete because this is the last account,
the server checks the tree and membership records again before
deleting. A change, unresolved admission or disagreement stops
that operation. A fresh confirmation is needed after one minute.
Leaving alone never deletes a channel.

## Room key renewal

Routine room renewals use a separate request. A verified renewal
completes outstanding refresh work for that room. A history request
finishes when the server stores the complete sealed bundle. Neither
can release a pending removal.

## Changing account keys

The home supplies the review in pages. An Owner's device submits
one signed continuation per channel. An approval expires after
ten minutes. Changing the rules during review invalidates the
confirmation. Nothing changes until the home verifies and applies
the whole set together. If the answer is lost, check the signed
receipt before trying again.

Try linking or recovery first. A linked change requires both signatures
and a continuation of each owned channel with the same staff and rules.
Without the old secret, sign in again with the password and confirm the
review. The home applies the same ownership rules as on closure. A last
Owner can lose a channel. An accepted successor can inherit unless
the private Owner is suspended. The login, restrictions and account
lifetime survive. Both paths end old contacts, revoke other logins and
pause groups with old devices until removal. A new key needs separate
admission. A disconnected app can request its signed receipt again.

## Running the commands

Every command on this page works whether the server is running or not.
Run them as the server's own user (see
[the hermod user](install.md#the-hermod-user-and-where-files-go)):

```sh
sudo -u hermod hermod-server user list
```

A running server checks its open connections against the database every
30 seconds. A password changed, or an account disabled or deleted, from
the command line ends that account's open connections within 30 seconds,
and a server role given or taken reaches its open apps within that time.
Those connections are told "You were logged out: the account was disabled
or deleted, its password was changed, or an Admin logged you out. Log in
again."

## Names and passwords

- An account name is 1 to 32 characters: letters and digits of any
  script and the usual punctuation, with no spaces and no `@`. A name
  does not start with `-`, which would read as an option to
  `hermod-server`. A name is kept as typed and compared without regard
  to case, so `Kim` and `kim` are one account. A person's address is
  their name, `@`, and the server's domain: `kim@example.org`. The name
  Echo is kept for the apps' test contact, and so is a name that reads
  as Echo, such as `Ech0`.
- Some names are reserved, for accounts and channels alike, so that
  nobody seems to speak for the server or its staff: `admin`,
  `administrator`, `owner`, `moderator`, `mod`, `support`, `staff`,
  `system`, `root`, `hermod` and `server`. They are reserved
  in any letter case, as names are compared, and in what looks like
  them, such as `R00T`. A person who asks for one is told: "The name
  Admin is reserved. Choose another name." A channel name that starts
  with `-` is refused too.
- A new account gets no name that looks like the name of an account on
  this server: `Kirn` beside `Kim`, a Cyrillic letter for a Latin one,
  a capital I for a small l. The apps and the sign-up page say: "That
  name looks too much like the name of an account that already exists.
  Choose another name." They do not say which account, so that nobody
  learns an account's name by signing up. `hermod-server user add`
  says which: "That name looks too much like Kim, which already
  exists." The names are compared by their skeletons, as Unicode
  Technical Standard #39 defines them.
- A password is 8 to 256 characters.
- Passwords are checked with OPAQUE (RFC 9807), so the server never sees
  them. It keeps only a record that it cannot guess passwords from. The
  apps, the web pages and `hermod-server user add` and `user passwd` turn
  the password into that record themselves. How it works is in
  [logging in](../protocol/docs/login.md).
- The server has one OPAQUE key, made the first time it starts or an
  account is added, and kept in the database. No password works without
  it, so back the database up; see [backups](operating.md#backups).

## Sign-ups

Who can sign up is one of three modes. It is **Closed** to start with.

| Mode | Command | Who gets an account |
|------|---------|---------------------|
| Closed | `hermod-server signups close` | Only those an Admin creates with `user add`, and those with a server invite. |
| By approval | `hermod-server signups require-approval` | Anyone can ask, on the sign-up page or in the apps, with a note to the Admins. The account works once an Admin approves it. |
| Open | `hermod-server signups open` | Anyone can sign up and use the account at once. |

Each command answers with the new mode, such as "Sign-ups: closed: only
Admins create accounts, or people with an invite."

Owners can also change the mode in the apps' **Server settings**, and in
**Who can sign up** on the `/admin` web page. Admins see the mode there,
with "Only server Owners can change this."

Signing up works in the apps too, over the same connection they log in
on, with the same rules as the web page: the name rules and the limit on
sign-ups per address. A server can run with its web pages off. The apps
check the password's length, since the server never sees it.

### Requests waiting for approval

Admins and Owners who are online hear about each request at once.

```sh
hermod-server signups list
hermod-server signups approve NAME
hermod-server signups reject NAME
```

`signups list` shows the mode, then each waiting name, as "Kim is
waiting, and wrote: NOTE", or "No requests waiting." The same requests are
under **Waiting for approval** on the `/admin` web page, with **Approve**
and **Reject** for each, and in the apps.

## Server invites

An invite lets someone sign up even when sign-ups are closed or need
approval, and their account works at once.

```sh
hermod-server invite create
hermod-server invite create --uses 5 --days 30
hermod-server invite list
hermod-server invite revoke ID
```

- `invite create` creates an invite and shows its code and link this
  once: "Save it now; it is not shown again." The server keeps only a hash
  of the code, with how many people it still lets in and when it ends.
  `--uses` is how many people it lets in, 1 to start with, at most 1,000.
  `--days` is how long it lasts, from 1 to 365; without it, the invite
  lasts as `[invites] days` says, 7 to start with, or as an Owner set it.
- `invite list` shows the unused invites, each with its number, the uses
  left and used, when it ends and who created it ("the command line" for
  these), or "No unused invites."
- `invite revoke ID` revokes one, by the number `invite list` shows.

The link looks like `hermod://invite?domain=example.org&code=CODE`, with
`&server=` and the WebSocket address added when `[server] websocket_url`
is set. Pass on the link, or the code with the server's address. An
invite works like a password until it is used up, so send it privately.

Admins can create invites from the apps too, for any number of people. If
`[invites] members` is on (it is off to start with), every account can
create them, each for one person, lasting at most `[invites] days`, with
at most `[invites] per_member` unused at once, 5 to start with. See
[`[invites]`](configuration.md#invites).

## Bots

A program built on Hermod, such as a bridge to another service or a
voice assistant, can ask for the bot label, saying what it does and who
runs it. The label shows only once an Admin approves it; people then see
that the account is a program, not a person. Admins and Owners who are
online hear about each request at once.

```sh
hermod-server bots list
hermod-server bots approve NAME
hermod-server bots reject NAME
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
and Owners also have the `/admin` web page, and whoever runs the server
has the commands here.

Moderators keep order:

- Read the reports people send, say what came of each, and delete one;
  see [reports](#reports).
- See public channels, their Owners, when each was created, recent
  member counts and how many visible connections are open.
- Suspend or delete a public channel, or lift its suspension. For an
  invite-only channel, open a verified member report to act on that
  channel. Staff never see its id or a list of private channels.
- **Delete channel**: its conversation, history, rules and members are
  deleted for everyone, and those in it are told. A public channel's name
  can be used again afterward, unless it is blocked.

Leaving gives up a membership place. Even when the last member leaves,
the channel stays in its creator's count until it is deleted. A sole
Owner can arrange an accepted handover or delete the channel.

Server staff cannot select someone for removal from a channel. They
can warn an account or restrict access to public channels as a whole.
See [warnings, suspensions and public channels](#warnings-suspensions-and-public-channels).

Admins also look after accounts:

- Approve or reject sign-up requests.
- Approve or reject bot requests, and remove bot labels.
- Disable and enable accounts. Disabling logs the account out everywhere
  at once. Nobody can disable or enable their own account this way, or
  the account of someone at their own role or above, and an Owner can be
  disabled or enabled only with `hermod-server user disable` and
  `hermod-server user enable`.
- Suspend an account for a time, and end a suspension early.
- Give one account its own number of invite-only channels it may have
  created and still have, in place of the server's number.
- Give one channel its own number of members it may have, in place of
  the server's number for its kind, on the `/admin` web page.
- Block public channel names, so nobody can create a channel with that
  name, however it is written. A channel that has the name already stays
  until it is deleted.
- Create server invites for any number of people.
- Send announcements and set the message of the day; see
  [announcements](operating.md#announcements-and-the-message-of-the-day).

Owners also run the server itself:

- Change the server's settings from the apps, in **Server settings**: its
  name, who can sign up, the talk time limit for the whole server (at
  most ten minutes), the highest voice quality, the history kept per
  conversation, the invite rules,
  how long announcements are kept, and the channel rules. Each starts as
  the config file has it; see
  [what Owners change from the apps](configuration.md#what-owners-change-from-the-apps).
- Make accounts Moderators or Admins from the apps, or take their role
  away. Owners are made only with `hermod-server`, and an Owner's role
  cannot be changed from the apps: take away their Owner role here first.
- Schedule a restart, or cancel it; see
  [restarting with a warning](operating.md#restarting-with-a-warning).

Deleting accounts, setting passwords, turning off two-step verification
and logging people out are done only with `hermod-server`. A role given
or taken from the apps reaches the person's open apps at once; one given or
taken here, within 30 seconds. Each request is checked against the
account's role at that moment. Someone without the role is told, for
example, "Only server Owners can do that."

Staff hear what their role can act on: Moderators and up hear of each new
report, Admins and Owners of sign-up and bot requests.

### Channel staff

Being on the server's staff gives no power inside a channel, only the
tools above. A channel's staff are on its signed staff list, each as its
**Owner**, **Admin** or **Moderator**, and sign what they do with their
own keys; see [channel staff](../protocol/docs/encryption.md#channel-staff).

- A channel's Moderators kick someone from the conversation, delete a
  text or voice message for everyone, nudge the whole channel, and
  interrupt someone who is talking. A kick from a public channel puts
  the person out for the moment. A kick from an invite-only channel
  ends their membership: they need a new invite link to come back.
  Lifting a ban leaves any separate kick in force, even if both apply
  to the same device and neither has reached the group yet.
- Its Admins also ban people, change the channel's settings (its talk time
  limit, history, voice quality and welcome message) and choose its
  Moderators. In an invite-only channel they can kick someone and
  change the channel's key at once (**Kick and change key...** in the
  apps), so that keeping that person out does not rest on the server
  that hosts the channel.
- Its Owners choose Admins, change the key and can **Delete channel**
  for everyone. Only server Admins and Owners create public channels.
  A private channel has one Owner. Both kinds keep their kind.

Nobody on a channel's staff kicks or bans someone with the same role or
a higher one, only someone with a lower role or none. An Admin cannot
kick or ban another Admin or an Owner, and an Owner cannot kick or ban
another Owner. The server refuses such a kick with "You cannot kick
someone with the same or a higher role in this channel." It refuses
rules that newly keep such a person out, by a ban of the person, a ban
of their server or a list of servers, with "You cannot ban someone with
the same or a higher role in this channel." This holds for staff on
other servers too, when federation is on. Someone who was banned before
they joined the staff, or before they reached that role, stays banned
until someone lifts the ban. An Owner who wants another Owner out first
takes them off the staff list or gives them a lower role, which only an
Owner can do.

The server also refuses an interruption of someone higher on the staff
list than the one who signed it. Every staff list keeps at least one
Owner.

### Reports

Anyone with an account can report a person or a channel to the server's
staff from the apps. A report can include the following information.

- Whom or what it is about: a person's full address, a public channel
  as `#Name@domain`, or the generic label “Invite-only channel”.
- What happened, one of: Spam, Harassment or threats, Hate, Sexual
  content, Pretending to be someone else, Illegal, Something else.
- A note in the reporter's own words, at most 1,000 characters. It can
  be left out.
- The items the reporter chose to include, at most 50: text messages as
  plain text, voice messages as plain Ogg Opus recordings that the
  reporter's device made from what it played, and a channel's welcome
  message. Each item says who said it and when, as the reporter's
  device read it.
- The conversation it happened in, if any.

A report is a claim. It never holds a signed message, a signature or a
key, so nothing in it can be checked against anyone's keys, and it
proves nothing outside your server. The Admins see the items the
reporter chose and nothing else of the conversation. The server cannot
read the conversation, so it cannot check the items against it.

The reported person is not told about a report.

#### Limits

- One account may send 5 reports an hour and 20 a day:
  [`per_hour` and `per_day`](configuration.md#reports).
- An account that was made in the last day may send 1 report a day.
- A report is at most 1,000,000 bytes, recordings included:
  [`max_bytes`](configuration.md#reports). The recordings in one report
  are at most 700 KiB together.
- The server keeps at most 1,000 reports with what they hold. Past
  that, it deletes the oldest that are resolved or withdrawn, then the
  oldest open ones that other servers passed on, and only then the
  oldest open ones your own people made.
- It keeps at most 100 reports that one other server passed on. Past
  that, the oldest from that server is deleted, so no server can push
  out what others reported.

Someone who is over a limit is told "You have sent many reports
recently. Try again later."

#### A second report about the same person

When someone reports the same person or channel again within a day,
the server adds the new report to the first one. The staff then have
one report to read, not several.

- The first report must still be open, be from the same account, name
  the same conversation, and give the same answers about passing it on
  to another server. A report that was passed on already takes nothing
  more.
- The new items go after the ones the report has. An item it has
  already is not added twice. The new note goes on a new line under
  the first note.
- The report keeps its first category and its first date. A day counts
  from that date.
- If the items, the note or the recordings would no longer fit in one
  report, the new report is kept by itself.
- The second report still counts toward what the account may send.
- The reporter's app says "Added to your earlier report about Kim." The
  reporter has one report to take back, the first.

#### Reading reports

Sign in with a staff account. Open **Reports** on the web or in an
app. Open a case to see what was submitted. A recording is available
from its web page after another access check. The server records the
read and each download. Operators have no direct case commands.

For an invite-only channel the host checks the reporter's admission
when the case is filed. Only an authorized case can offer a channel
action. The case never reveals an internal routing id, a link to join,
or other cases about that private room.

#### Reports about the staff

Staff cannot review their own complaint or a case about their account
or channel. An Admin or Owner can review a case about a Moderator.
A case about an Admin needs an Owner. A case about an Owner needs
another Owner. If nobody qualifies the case stays unavailable until
an eligible reviewer exists or the retention period ends.

#### Resolving, withdrawing and deleting

- Resolve an open report as acted on, no action needed or false.
- The reporter is told once that the Admins looked at the report,
  and never what they did. The apps say "example.org's Admins have
  looked at your report about Sam." The reporter is told within a
  minute if they are logged in, and otherwise when they next log in.
- A false report counts against its reporter. To stop taking reports from an account, run
  `hermod-server user no-reports NAME`. Their reports are then
  refused with "Your server does not take reports from your account."
  `hermod-server user reports-ok NAME` takes them again.
- A reporter can take a report back from the apps while it is open.
  What it held is deleted at once. The server remembers only that the
  report was made and withdrawn.
- With federation on, a report that was taken back after your staff
  passed it on is withdrawn on the other server too. Your server tells
  that server, which deletes what its copy held and keeps only that the
  report was withdrawn. It tries again every 5 minutes until that
  server answers, for as long as your server keeps the report's
  summary. A copy that the other server's staff resolved already stays
  as they left it.
- When you delete an account, its open reports are deleted with it. One
  that your staff passed on to another server is withdrawn in place of
  deleted: what it held is deleted at once, its summary names nobody,
  and the other server is told to withdraw its copy, as above.
- A report that its reporter takes back while your staff are passing
  it on is withdrawn on the other server as well. The staff member is
  told "Report ID was taken back by its reporter while it was passed
  on. example.net is told to withdraw its copy." A report that is
  deleted in that moment is withdrawn there with one try, and the
  staff member is told whether the other server could be told.
- In the same way, a report that another server passed on to yours is
  withdrawn here when that server says its reporter took it back. Your
  staff then see "It is withdrawn by its reporter." A server can
  withdraw only the reports that it passed on itself.
- Authorized reviewers can delete a report. This does not delete a channel.

#### How long reports are kept

The [`[reports]`](configuration.md#reports) section sets these.

- What a resolved report held, its note, items and recordings, is
  deleted 90 days after it was resolved (`keep_days`).
- An open report that nobody resolved in 180 days ends as no action,
  and what it held is deleted (`open_days`). Its reporter is not told
  that anyone looked at it.
- What stays after that is the summary: who reported whom or what,
  what happened, the dates and the outcome. It is deleted 365 days
  after the report was resolved or withdrawn (`summary_days`).
- When an account is deleted, its open reports are deleted, and its
  name is taken out of what the server remembers of its other reports.

#### The record of what the staff did

Staff actions record the actor, time and outcome. The operator command
`hermod-server audit list` shows public actions only. Use `--about NAME`,
`--admin NAME` and `--since YYYY-MM-DD` to filter them. It discloses
no report contents, private targets or free text from a warning.
An authorized reviewer sees the record for a private case only within
that case.

#### Reports and other servers

With [federation](operating.md#federation) on, a report can be about
someone or a channel on another server, or about something that
happened in a conversation another server hosts. The report still goes
to your server's Admins only. The reporter chooses three things in
the app:

- Whether your Admins may pass the report on to the Admins of
  that server. They may not, to start with.
- Whether the reporter's address goes with it. It does not, to start
  with.
- Whether the reporter's note goes with it. It does not, to start
  with.

The case shows the forwarding choices.

- "example.net is another server; the reporter allows passing it on,
  without their name and without their note." The words "with" and
  "without" follow what the reporter chose.
- "example.net is another server; the reporter does not allow passing
  it on."
- "Passed on to example.net."

An authorized staff member can forward a report from the apps. It
goes to the server of the reported person or channel or, if that is
your server, the host of the conversation. Forwarding is refused
when the reporter withheld permission, when
the report is not open, when it was passed on before, and when it is
about nobody and no conversation on another server.

What crosses is whom or what the report is about, what happened, when
the report was made, and the items the reporter chose, recordings
included. Before your server sends it, it takes out:

- The reporter's address, unless they chose to be named. The
  reporter's own items then say "The reporter" in place of the
  address. A reporter whose account is
  [local to your server](#local-accounts) is never named.
- Everyone else's address. An item from anyone but the reporter and
  the reported person says "Another member", whatever the reporter
  chose.
- The note, unless the reporter chose to send it.
- The conversation, unless the other server hosts it. A public channel
  on your server that other servers can reach is named by its name. A
  channel on your server only (`&Name`) is not named.

A report never carries a signed message, so it proves nothing on the
other server either.

A report that another server passed on to yours is in the same list,
under an id of your server's own. The case says "someone on
example.net, who is not named" in place of the reporter when the
address was left out, and ends the line with "Passed on by
example.net." When that server passed on more than one open report
about the same person or channel, the line that sums them up says
"example.net passed on 2 of them; those it passed on in one day count
as one reporter.", so that one server cannot make a person look
reported by many. The case shows what came of that server's
earlier reports in place of the reporter's. Your server takes a report
from another server only about one of your accounts, one of your
channels or a conversation your server hosts, holds it to the same
sizes as a report from your own people,
[`max_bytes`](configuration.md#reports) included, keeps one sent twice
once, and takes at most
[`reports_per_hour`](configuration.md#federationlimits) from each
server. A report that was passed on to your server is not
passed on again.

Your server writes the report down in its database before it answers
the other server, so an answer means the report is kept, also if your
server stops right after. It looks up afterwards whether it has the
account or the channel that the report is about, and drops a report
about one it does not have. So the other server cannot learn from the
answer, or from how long the answer takes, whether an account or a
channel is there. Reports and withdrawals from other servers wait in
one line and are worked in the order they came, also after a restart.
At most 256 wait, and at most 64 from any one server, so that one
server cannot fill the line and keep out the reports of others. While
the line, or that server's share of it, is full, your server answers
status 503, and the staff member on the other server is told "Report
ID was not passed on", with that status. A report that cannot be kept is
logged at the `error` level as "a report from another server", with
the reason and never with what the report says.

When you do not want a report passed on, or it was not allowed, you can
still act on your own server: `hermod-server federation block-account
ADDRESS` cuts one account on another server off, and
`hermod-server federation block DOMAIN` its whole server. See
[which servers yours talks to](operating.md#which-servers-yours-talks-to).

### Warnings, suspensions and public channels

Staff have three ways to act on an account, short of disabling it: a
warning, a suspension, and keeping the account out of public channels.
None of them shows the staff anything the person said. The commands
for the three are `warn`, `suspend` and `restrict`.

- A staff member acts on nobody at their own role or above, and not on
  their own account. A Moderator acts on accounts with no role, an Admin
  on Moderators and accounts with no role. Someone refused is told, for
  example, "Kim is one of the server's staff at your level or above. Ask
  an Owner."
- An Owner is acted on only from the command line: "Kim is a server
  Owner. Owners are acted on only from the server's command line." The
  command line acts on any account.
- A signed-in reviewer may act on an account from an eligible report.
  The action is recorded. Resolve the report separately.
- Each action is recorded: who did it, to whom, and when.
- Done from the apps, an action holds at once. Done from the command
  line, it holds within 30 seconds on a running server.

There is no appeal inside the apps. Someone who disagrees writes to you
some other way, and a staff member ends the suspension or lets the
account back in.

#### Warnings

A warning is text a staff member writes, at most 1,000 characters. A
Moderator can send one. The person's apps show and speak it once:
"Warning from example.org's Admins: TEXT". It reaches the person now if
one of their apps is logged in, and at their next login otherwise.

- The staff member writes the warning. It names no reporter. Do not
  quote a report in it: the reporter chose to show those items to the
  staff, not to the person reported.
- A warning comes from your server, so it is not end-to-end encrypted.
- The server keeps the text until one of the person's own apps has it,
  then deletes it. The record of what the staff did keeps the text too,
  for 730 days (`audit_days`).
- An app that someone let in through OAuth is not given warnings.
- Only an account on your server can be warned: "ADDRESS is on another
  server. Only an account of example.org can be warned or suspended
  here."
- The warning does nothing else. The account keeps working as before.

The command is `hermod-server user warn NAME TEXT`. It answers "Warned
Kim. They are told now if they are logged in, and at their next login
otherwise."

#### Suspensions

A suspension keeps an account from logging in for a time, and ends by
itself. An Admin can suspend an account; a Moderator cannot.

- It lasts from one minute to five years. Anything else is refused: "A
  suspension lasts from one minute to five years. Disable the account to
  keep it out for good."
- The account's connections end at once. Each of its apps is told until
  when, and the reason if the staff member gave one, at most 500
  characters. The apps say "Your account on example.org is suspended
  until DATE. The Admins said: REASON."
- Until the time passes, every login is refused with the same message,
  with a password, a saved login, a login link or the web pages. The
  apps keep their saved login, so they connect again by themselves when
  the suspension ends. A browser that was logged in to the web pages
  has no session until then.
- A suspended staff member does nothing as one of the staff: every
  request is refused with "Only server staff can do that." Ending a
  suspension, or letting an account back into public channels or a
  channel, is an action on the account like the others: nobody does it
  for their own account, or for someone at their own role or above.
- A suspended account is not in the directory: nobody can look it up,
  send it a contact request or invite it. It gets no push
  notifications. Its contacts, channels, keys and history are kept.
- The reason is kept on the server until the suspension ends or is
  ended, and in the record of what the staff did.
- Suspending an account that is suspended already sets the new time and
  reason.
- Only an account on your server can be suspended. To keep an account
  on another server away from yours, use
  `hermod-server federation block-account ADDRESS`.

The commands:

- `hermod-server user suspend NAME --for TIME` suspends the account.
  `TIME` is a length of time: `7d`, `12h`, `30m`, `"2 weeks"` or
  `"1d 12h"`. A day is 24 hours and a week is seven days. Months and
  years are refused, since their length depends on the date: write days
  or weeks. `--reason TEXT` gives the reason the person is told. It
  answers "Suspended Kim until 19 December 2026, 14:00 UTC. The
  suspension ends by itself."
- `hermod-server user unsuspend NAME` ends the suspension early: "Kim
  can log in again." For an account that is not suspended: "Kim is not
  suspended."

A suspension is not a disabled account. `user disable` has no end and
gives no reason; see [account commands](#account-commands). A suspension
takes the account out of no conversation's encryption: the server keeps
its devices out of every conversation while it lasts.

#### Leaving ownership or ending a channel

On a public channel, **Leave with another Owner** keeps every
other Owner and moderator in place. The server checks all surviving
account lifetimes, preserves the existing signed rules and records
the departure. A move, promotion or another departure can change
the list. Review the channel again if it changes.

Only the sole remaining Owner can choose **Delete channel**. The
server verifies the current device, account, channel and assignment.
It tells members, retires the room and keeps a receipt for 30 days.
Replaying the request cannot close another channel under the same
name. Staff actions use separate public or report controls.

#### Deleting your own account

Log in again with your password and any second factor. A saved device
login or one-time link cannot open the checklist. The login stays
fresh for five minutes. The same checklist is available from another
device after a fresh login. Confirmations belong to one login only.

Settle every channel you own. A future successor does not complete
an immediate handoff. A new holding invalidates the review. Canceling
the checklist leaves completed actions in force. The server drops
an inactive checklist after 30 days.

The server checks the complete current list again under the write
lock. It revokes logins and records the receipt in the same write
that deletes the account. For 30 days a device with the exact secret
from its signed confirmation can recover the reply. A name cannot
retrieve it. A missing reply leaves the outcome unknown.

#### Closed accounts

In Server admin choose **Review closing** beside an account below
your staff level. Review the warning and choose **Permanently close**
or **Cancel**. For temporary loss of access use **Disable**. The
review shows no list of channels. It applies only to that account in
that login. Changing browsers or reconnecting requires another review.

Running `user delete NAME` explains the consequences. Add `--confirm`
to close the account permanently. The warning is the same for every
account. The command reveals no channel list or count.

Existing local co-owners continue a public channel. If the last Owner
has named a successor who accepted and still holds a signed place, the
channel passes to that member. A suspended successor inherits the
channel with the suspension in force. Without a successor the channel
ends for everyone. Missing evidence blocks closure. A new Owner signs
the next staff list and the unchanged rules before making edits.

Closing an account during its suspension deletes all the private
channels it owns, even with an accepted successor. The successor's
own account and channels stay intact. A disable or a channel hold
alone does not have this effect. After expiry or early release the
usual succession rules apply. The server checks the signed hold
when it closes the account.

For an account with an identity, its home server signs the final
status with its federation key, identifying the account lifetime,
identity key, event, time and signing key generation. Registering the
same name again creates a different lifetime.

For groups hosted here the server checks every occupied device,
including devices in contact conversations. It records the signed
closure and the pending removals in the same transaction that erases
the login. Sending waits until a member commits the removals.
An older group still awaiting adoption can use an authenticated
closure from after the upgrade. A name alone never authorizes removal.
The server retains the proof for 30 days and longer while an affected
device remains or a frozen group might need it for adoption.

Disabling an account is reversible. It cannot supply a final closure
for the public group.

#### Keeping an account out of public channels

A Moderator can keep an account out of public channels. The account
opens no public channel and creates no public channel. Its contacts, its
group conversations and the invite-only channels it is in are not
touched. It lasts until a staff member lets the account back in.

- The account is put out of the public channels it has open, at once.
  Its apps say "An Admin of example.org keeps your account out of
  public channels." The person is not told a reason. A reason given
  with `--reason TEXT`, at most 500 characters, is for the record only.
- Creating a channel is refused with the same message.
- With federation on, your server also keeps the account out of public
  channels that other servers host. It leaves such a channel for the
  account as soon as the other server lets it in, and tells the app the
  same message. The other server sees the account leave, and is not
  told why.
- With federation on, you can also keep an account of another server
  out of the public channels your server hosts. Give its full address,
  such as `sam@example.net`. Its apps say "An Admin of example.org
  keeps your account out of public channels there." It still opens
  public channels on its own server and on others. Your server stores
  the address until you let it back in.
- A public channel is one with a name that anyone can open. Your server
  knows a channel on another server is public from its signed rules. A
  public channel on another server that has no staff has no rules to
  show, so your server cannot tell it from a group conversation and
  does not keep the account out of it.

The commands:

- `hermod-server user restrict NAME` keeps the account out: "Kim is
  kept out of public channels until you let them back in. Contacts and
  invite-only channels are not touched." For an address on another
  server: "sam@example.net is kept out of the public channels of
  example.org until you let them back in."
- `hermod-server user unrestrict NAME` lets it back in: "Kim can open
  public channels again.", or "sam@example.net can open the public
  channels of example.org again."

## Local accounts

An account can be local to this server. A local account is for someone
who uses this server only and wants no other server to learn that the
account exists.

What a local account is to other servers:

- Another server that looks the account up gets the answer for a name
  that no account has. The answer is the same in every byte but the
  name, and the server does the same work to give it.
- A contact request, invitation or any other note from another server
  for the account is refused with the answer for a name that no account
  has. Nothing is kept.
- Nothing the account does goes to another server. A report of its
  that the staff pass on to another server goes without its name,
  whatever it allowed when it sent the report.

What a local account cannot do:

- It cannot look up or add a contact on another server, or leave a note
  there. The app says: "Your account is local to example.org, so it
  cannot reach kim@example.net."
- It cannot find, list, ask to join or open a channel that another
  server hosts.
- It cannot open, create or ask to join a channel that other servers
  can reach, on this server either: a channel written
  `#Name@example.org`, or an invite-only channel that takes people from
  other servers. The server
  says: "Your account is local to example.org, so it cannot be in a
  channel that other servers can reach."
- It cannot be made Owner, Admin or Moderator of a channel that other
  servers can reach. Whoever names it is told: "The account of Kim is
  local to example.org, so it cannot be on the staff of a channel that
  other servers can reach." An account that is on such a channel's
  staff when it becomes local stays on the channel's signed staff list,
  which the server cannot change. The server takes the next staff list
  for that channel only without it, so the channel's Owners take it off
  with their next change.
- It cannot stay in a conversation that an account of another server
  opens. The server puts the local account's devices out of the
  conversation as the other server starts to follow it, and tells each
  of them that the account is local to this server.

What a local account keeps: its contacts on this server, the channels on
this server only (`&Name`), and the invite-only channels that take
people from this server only. Its contacts on other servers stay in its
list and are shown as not reachable.

Who sets it:

- The person, in their app, with **Local to this server**. In the
  desktop app it is under File > Account > Privacy. In the terminal apps
  it is `settings set local-account on`. They can turn it off again the
  same way.
- An Admin or Owner, on the account's web page with **Make NAME local
  to this server**, or with `hermod-server user local NAME`. Set this
  way, the person cannot turn it off. Their app says that the server's
  Admins set it. **Let NAME reach other servers again**, or
  `hermod-server user federated NAME`, undoes it and gives the choice
  back to the person. Staff act on nobody at their own role or above,
  and not on themselves: an Admin changes their own account in their
  app. Moderators cannot set it.
- The server, for new accounts, with `[federation] new_accounts =
  "local"` in the configuration file. See
  [Configuration](configuration.md). An account that starts local this
  way is not locked: the person can turn it off.

When an account becomes local while it is logged in, the server tells
its devices and closes the rooms it has open that another server can
reach. From the command line this takes up to 30 seconds while the
server runs. When the account can reach other servers again, its
contacts on other servers work again. It has to join again the channels
it left.

Each change by an Admin or from the command line is in `audit list`, as
"made local to this server" or "let reach other servers". A change the
person makes is not recorded there.

What this does not hide: a server that talked to the account before it
became local still has what it learned then, such as the account's name
and keys. From then on it gets no answer that shows the account still
exists. Push notifications that a device registered for a room on
another server stay registered there until the device next connects.

The commands:

- `hermod-server user local NAME` makes the account local: "Kim is
  local to example.org now. Other servers get the answer for an account
  that does not exist, and the account cannot reach other servers or be
  in a channel they can reach. Its contacts on other servers stay in its
  list as not reachable. The person cannot change this themself."
- `hermod-server user federated NAME` undoes it: "Kim can reach other
  servers again, and they can find the account. Channels it left have to
  be joined again."

## Account commands

Every `hermod-server user` command:

- `user add NAME`: creates an account, asking for its password twice
  ("New password:", then "Confirm password:"). Add `--owner` to make it
  an Owner, and so an Admin; `--admin` to make it an Admin; or
  `--moderator` to make it a Moderator, which cannot go with the other
  two. It answers "Created NAME." with the role, such as "Created Kim, the
  server's Owner."
- `user passwd NAME`: sets a new password, asking for it twice, and logs
  out the account's browsers and devices. Accounts made before passwords
  were checked with OPAQUE need this once before they can log in with a
  password; logins kept on their devices go on working.
- `user list`: lists the accounts, one a line, with what applies to it
  in brackets: its role, "disabled", "suspended until 19 December 2026,
  14:00 UTC", "kept out of public channels" and "local to this server"
  or "local to this server, set by the Admins", such as "Kim (Owner)".
  After them come the accounts of other servers that are kept out of
  this server's public channels, such as "sam@example.net (on another
  server, kept out of this server's public channels)". With none: "No
  accounts yet. Add one with: hermod-server user add NAME".
- `user make-owner NAME`: makes the account an Owner, and an Admin.
- `user remove-owner NAME`: takes away the Owner role; the account stays
  an Admin.
- `user make-admin NAME`: makes the account an Admin.
- `user remove-admin NAME`: takes away the Admin role. It refuses an
  Owner: "remove their Owner role first with user remove-owner".
- `user make-moderator NAME`: makes the account a Moderator.
- `user remove-moderator NAME`: takes away the Moderator role. An Admin or
  Owner stays one.
- `user disable NAME` prevents login and logs out the account's devices.
  The account keeps its memberships. Its channels pause while it is
  disabled, including channels with another Owner.
- `user enable NAME` lifts that disable. A separate timed suspension
  or another Owner's restriction remains in force. Each signed release
  identifies the exact restriction it ends.
- `user warn NAME TEXT`: sends the account a warning from
  the server's Admins; see [warnings](#warnings).
- `user suspend NAME --for TIME [--reason TEXT]`: keeps
  the account from logging in for a time; see
  [suspensions](#suspensions).
- `user unsuspend NAME`: ends a suspension early.
- `user restrict NAME [--reason TEXT]`: keeps the account
  out of public channels. `NAME` can be the full address of an account
  on another server; see
  [keeping an account out of public channels](#keeping-an-account-out-of-public-channels).
- `user unrestrict NAME`: lets the account into public channels again.
- `user local NAME`: makes the account local to this server, which the
  person cannot undo; see [local accounts](#local-accounts).
- `user federated NAME`: lets the account reach other servers again, and
  gives the choice back to the person.
- `user channels NAME N`: gives the account its own number of invite-only
  channels it may have created and still have, in place of
  `[channels] private_per_account`: "Kim can have 40 invite-only
  channels." `0` is no limit: "Kim can have any number of invite-only
  channels." `user channels NAME default` puts the account back on the
  server's number: "Kim can have as many invite-only channels as the
  server allows everyone." `N` is at most 100,000. The account must be one
  of this server; an account of another server creates no channels here.
  Each change is in `audit list`. Admins and Owners can do the same on
  the account's web page.
- `user delete NAME --confirm` deletes the account and what the server keeps for
  it: its keys, devices and logins, its encrypted contacts and settings,
  and messages waiting for it. This cannot be undone. The server signs
  the [final closure](#closed-accounts) for an account with an identity.
  A disputed key or an incomplete review can block deletion.
  The command reports the delay without
  listing any channels. The server checks signed ownership separately
  from the limit on how many channels an account can create. An
  unrelated disputed channel or a moderation role cannot block deletion.
  Owners have accounts here. A private channel has one Owner. A public
  channel can have several. Changing the room key never changes owners.
  Members of other servers can moderate federated channels.
  On first startup the server deletes a channel if the signed roster
  has several private Owners, a foreign Owner or no local Owner.
  It also deletes an old channel whose frozen room still has a pending
  account deletion, because that deletion cannot identify which
  registration ended. A completed removal or a server ban does not
  trigger this rule. The server closes the current and earlier rooms
  and queues final notices to proven members and following servers in
  one write. Restarting does not repeat the deletion. The offline
  account command never performs startup deletion. Unreadable data
  alone cannot authorize deletion. Staff cannot choose a replacement
  or list private channels. Offline devices check for retirement on
  reconnect. A device asks before erasing an old copy it cannot match.
  Handing over a private channel requires a signed acceptance from a
  current local member. Naming a successor offers no early privileges.
  Leaving the channel or server cancels the nomination. The Owner gets
  a private notice, including after being offline.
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

A role given or taken with these commands reaches the person's open apps
within 30 seconds if the server is running, and their next login if not.
Each command says so; `user make-admin kim`, for example, answers "kim is
an admin. If the server is running, their app offers the admins' tools
within 30 seconds."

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
sudo -u hermod hermod-server user add kim --password-stdin < kim-password.txt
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
hermod-server user second-factor-off NAME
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

## Evidence for a local channel member

A recent open only counts against capacity. The host checks the
account signature, ticket key, issuer on the verified roster and
ticket terms separately. The place follows the same channel across
moves. Signatures still refer to the room where the member joined.
A guest cannot take ownership. A departure or identity change
revokes the place and cancels nominations. A later open alone cannot
restore either. The server deletes this evidence with the channel.

## Adding another Owner

A public channel's current Owner offers a local member a place as a
co-owner. The member checks the proposed roster and accepts the
specific offer. The server checks both signatures and the current
authority together. No other roles, bans or rules change. Private
channels have a single Owner and use a handoff instead.

## When an Owner is suspended

A suspension freezes each channel that account owns. Disabling the
account also freezes those channels. Neither action transfers or ends
ownership. Lifting one restriction leaves every other reason in place,
including a co-owner's suspension and the channel's own suspension.
A staff exception for one channel applies only to the selected event.
A later suspension can freeze that channel again. A timed suspension
ends automatically when the server checks the deadline.

## Device authorization

For a local group change the device proves possession of both the
key registered at login and its membership key for that room. Another
phone on the same account cannot answer in its place. Closing or
leaving the room discards that authorization. A new device list or
identity requires a fresh check before another change.

## Starting an encrypted group

### Changing the server's Remove key

Run `hermod-server server proposer` to see the current generation.
For generation 3, request a replacement with
`hermod-server server proposer --rotate 3`. Add `--revoke` for
a compromised key. The server applies the request before using the
proposer again or at startup. The request names one generation so
repeating it cannot replace its successor.

On ordinary rotation a group keeps its installed key for Removes,
including new causes. A surviving member can install the active
successor after pending removals. If every device is due, the
replacement checks the same signed Removes against the old tree
and starts the fresh group with the active key. An upgraded group
rejects its old key even if another group still uses it.

If the active key changes again while a private restart awaits
approval, the old review expires. The starter submits a fresh
group for the Owner to check. The original backed removals stand.

On reconnect the device brings its previous group head and the
channel roster it pinned. Its home server checks the returned
decision against that request before forwarding it. Missing or
conflicting evidence keeps the room paused. Only the channel Owner
and the host check the local ownership assignment id.

An eligible device checks for requests from returning members. If
there is no request for it, the server sends nothing. Only a verified
grant can release a key.

The last group to upgrade or end erases the old signing pair in
the same transaction. The server logs the final status before
answering the next proposer lookup or at startup. Public records
remain available for replay.

Use `--rotate 3 --revoke` even if generation 3 is already retiring.
This stops its use and invalidates pending proposals under it.
Revoking a retiring key leaves the active successor unchanged. The
reasons remain pending. A surviving member can install the active
key so the server can reissue the proposals. Without one the group
stays paused.

### Creating and repairing the group

If the joining key cannot be opened, report that snapshot. The host
asks current members to seal the joining key again. It accepts one
answer for the unchanged group and retires all pages of the old
snapshot. A repair never discloses a new joining key to the host.
If no device can verify the accepted group, sending stays paused.

On creation and adoption the host verifies the initial public tree
with OpenMLS. The initial joining key is visible to the host during
this operation. There is no conversation in that starting epoch.
The device advances the group immediately and seals the next joining
key. A failed write publishes nothing. After a lost reply the same
device can check the exact request without submitting the clear
starting state again. The host keeps the public tree, including device
membership, and sees key renewals. Staff receive no room key.

A renewal keeps the device's existing place. A self-join carries a
second copy sealed with the room key for members to check. A device
returning to an occupied place must retain the same membership signer.
Waiting removals hold new joins and renewals.

An existing member who missed the successor's join can retrieve it
through ordinary replay while it is available. A change of room key
does not change the room in which the invitation was signed. A device
that cannot verify the original admission keeps its previous trusted
roster and waits. A succession receipt alone cannot replace the check.

If the member also missed a restart, the device can replay from its
last verified group. The member reconstructs the tree and sealed
group information locally and checks the saved admissions and
signed head. A replacement phone can authenticate a request, but
its login alone cannot recover a lost group. The host seals
the remaining changes before retiring the old group. The device checks
each change up to the exact head named by the restart receipt. It can
then check the succession and the new Owner's approval. A missing
change or a conflicting signature leaves the room paused.

Only a continuing account with a device in the old tree can retrieve
changes after its admission. The host checks access on every part.
The original 30 days and 64 changes run across the restart. No
conversation or history key goes into this replay.

When every occupied device is due for removal, an eligible replacement
can request a frozen view. The server verifies every signed Remove and
its backing against the stored tree, including deferred batches. It
checks the requester's device and continuing place on each page.
The view contains only the sealed copy of the current joining key.
Any change of snapshot invalidates the preparation.

For a private channel, the Owner signs the unchanged rules for the
exact new room and generation. While the Owner is offline the channel
waits. The server keeps the signed request and proposed head. It
discards the starting export. On approval the starter submits the
same draft again. A public channel keeps its room id and skips this
signature. Only one attempt can win. A competing device with a
continuing place can retrieve the signed result.

Closing the Owner's account cancels every pending start. An accepted
successor who still qualifies can continue the roster and approve a
fresh start. An active account suspension at closure ends the private
channel even with an accepted successor. Lifting the suspension before
closure restores the usual succession rules.

An Owner can offer a handover or name a successor only after the
local member has joined the encrypted group on a device. The server
checks the occupied tree and signed join at the offer, acceptance
and transfer. A device can go offline and keep its place. When
the member's last device leaves the tree, pending offers and the
accepted designation lapse. The Owner receives a notice. The
member keeps any separate account right to rejoin. A later join
requires a fresh offer and acceptance to transfer ownership.

For a private channel the Owner and candidate also sign a
conditional transfer tied to the exact current place. The server
checks both signatures against the private designation and its
acceptance before it can take effect. Leaving, withdrawal or a
change of Owner invalidates the grant. An older designation without
the separate signatures needs fresh agreement to support member
replay. The server cannot recreate a missing signature.

The successor can link a replacement identity while signing the
first roster. A device checking that link needs both account
signatures and the home server's signed retirement of the old
identity. A successor who arranged another succession before
signing the first roster must also prove which term it belonged to.

A member who missed succession requests the executed link from
their saved roster. The host checks the signed device request,
current access and membership at the change. Recovery through a
retired room also needs the matching restart receipt and unexpired
replay evidence. Only after verifying the change can the device
use the successor’s roster to check a fresh restart.

Closure and withdrawal compete for the same write. Withdrawal
first ends the grant. A withdrawal that arrives after execution
cannot undo the succession. A replacement offer has no effect
until accepted. Check that the candidate's non-guest place still
matches the signed transfer and began no later than the offer.
Leaving and returning requires a new designation.

The host's signed disposition settles only which private grant
was active. A returning device must still check both signatures,
membership, account standing and the signed channel history. It
keeps the old pin on a conflicting receipt or missing evidence.

An eligible device returning to the old room can find the signed
outcome using the original channel creation and group. The server
checks its current device list and continuing place. It refuses the
excluded devices even if a new device uses an old identifier or key.
Only a current member of the new group can answer a key request.
The two devices use separate requests for the evidence and the new
private key. The server can see each purpose and relay the sealed
answer. It cannot open the answer.

Requests expire within seven days. The encrypted verification bundle
and its headers expire with the first replay entry, after at most
30 days or 64 changes. A signed receipt survives that cleanup.
Without the old evidence or a trusted member checkpoint, the device
must wait. The receipt alone cannot establish a new membership.

Locking joins stops new accounts, including attempts to join directly
with an encrypted group change. An existing member can keep using the
room. To join from another phone, the account must prove a current
place through ownership or a signed admission. A name in the capacity
count is insufficient. Unlocking never revives old invitations.

A staff action or a change to an ownership offer can make a pending
request stale without changing the encryption keys. The host updates
the room in the same write. Read its current state before trying again.

When a device leaves or is taken off the account list, the host
stops forwarding voice in progress. It checks the current epoch
again before storing a recording or message. A device must check
the room's keys again before sending.

Only a new self-join opens a window for sharing past messages.
The device signs its own handoff key. For up to seven days from
the join, the host keeps sealed replies for that admission alone.
Removing it also erases incomplete replies. Rejoining on the same
phone does not recover an earlier reply.

The host matches a kick to the staff list and the devices in the
group when the action was signed. It keeps the signed staff record
with the change so a device which missed it can check the action.
Lifting a ban cancels that reason alone.

The host asks one connected device to apply the pending batch for
up to 15 seconds. Disconnecting or declining lets it ask another.
A device due to leave cannot carry a removal. Other eligible
devices can volunteer without waiting. A room stays paused until
the causes are resolved, including across a server restart.

Each page of a tree, sealed joining key or list of occupied places
belongs to one snapshot. If the revision changes during the read,
start again. Returning members can fetch missed commits and their
evidence from the same snapshot. A gap in that record requires a
fresh check of the group. The server never returns a former joining key.

For each current self-join the server keeps the signed head and the
sealed copies of the admission note and commit. Current members can
check these after the replay window closes. Only members can judge a
private invitation. A signed report pauses the room while a member
checks the failed rule. It cannot make the server remove anyone on its
own. Replacing or removing that admission erases its working proof.

The device that leaves signs its exact place in the group. It can
deliver that request again after a disconnect. The host records the
reason before acknowledging it. The remaining devices can verify the
host's proposed removal against that signed request. Only a member
outside the target set can commit. The host saves the original
proposal with the commit for returning devices.

A signed device list takes effect in all the account's hosted groups
at once, including rooms nobody has open. Only a place in the
group's tree counts. Opening a room or appearing on its channel
member list does not give the room a copy of the device list.
The server compares both the device identifier and its key.
A newer signed list that restores
both cancels only that reason for removal. The server retains the
signed correction for devices that missed it during the same epoch.
