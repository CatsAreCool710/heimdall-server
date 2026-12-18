# Privacy for operators

While a guest pass is in effect the host links its signed terms to
each admitted device. Working evidence stays with that admission
through an unresolved expiry. It is released on settlement or
replacement. The removal carries a room-sealed copy for members to
check during replay. It reveals no new ticket labels.

Hermod is made so that what a server would be most tempted to look at
is not there to look at. This page is for the person running the server.
The full design, and the complete list of what a server sees, is in the
protocol's [privacy design](../protocol/docs/privacy.md), above all
[what the server sees](../protocol/docs/privacy.md#what-the-server-sees).
How the encryption works is in
[the encryption design](../protocol/docs/encryption.md).

None of this has had an independent audit. Take it as what the design
intends, not as a guarantee.

## What your server can see

- **Accounts and logins**: who has an account, when they log in, from
  which IP address while connected, how many devices they have, and
  whether they use an authenticator app or passkeys. Not their passwords:
  logins use OPAQUE, so the server never sees one.
- **Who talks to whom**: as with other chat servers, it knows who is
  connected and which conversations they are in, and so who talks with
  whom, when, and for how long someone talks. It keeps that in memory
  only and does not log it, and uses it to pass conversations on and to
  keep banned people out of channels.
- **Public channels**: their names, rules and staff, and who is in them.
- **Whether each channel is on this server only or open to other
  servers.** New channels are on this server only. Other servers are
  told nothing of such a channel: not its name, not that it exists, and
  nothing that happens in it. The room of a public channel comes from
  its name, so another server that runs changed software can ask for
  the room of a name it guesses. The server answers that as it answers
  for a name that no channel has, after the same lookups, so the other
  server does not learn whether a channel of that name exists.
- **Invite-only channels**: that they exist, their staff, rules and bans,
  and who is in them while connected, but not their names.
- **Conversation membership and key changes**. The hosting server
  stores the public group tree, the account and device at each place,
  and approximately when keys change. Two places can belong to one
  device in an older group. A server following the room sees
  the public changes it relays. At creation or adoption the first
  snapshot includes a joining key. The group advances before anyone
  joins or speaks. Subsequent joining information stays sealed. Public
  state gives staff no key to text, voice or history.
- **Accounts at upgrade**. For a room the home already followed,
  it can receive an existing signed device credential with the room
  and membership key. The hosting server learns the account lifetime
  and any signed ending. These answers stay out of the public
  directory. The host drops the temporary lookup records on
  adoption or retirement. Forgetting the follow, seeing the new
  snapshot, or learning of the accepted adoption or a fresh creation
  ends the home's permission to answer. Account records survive
  while an old hosted or followed room can still need them.
- **Signing keys**. Public verification keys, their generations,
  validity periods and revocations survive deletion of the corresponding
  signing secrets. Devices check these values independently of the
  server actions they verify.
- **Remove proposer**. The first server start creates a separate
  OpenMLS signing key. The public log entry identifies the server,
  generation, public key, status and publication time. There is no
  channel or member id in it. A device checks a fresh server signature
  together with inclusion and consistency proofs.
  A retiring key can issue only Removes in groups still using it.
  Its final public status can reveal when the last such group stopped
  using it. The server keeps no additional membership list for this.
- **Removal work**. The host retains the signed reason for an
  outstanding removal through restarts and refusals. A member device
  makes the change. The server keeps the accepted change and backing
  for replay for up to 30 days or 64 changes, whichever comes first.
  Attempt records expire after 30 days. For a missing or expired
  result the server echoes only the device's own request details.
  It records no new receipt for a lookup. Incomplete uploads expire
  after ten minutes or on restart. A retired group leaves
  a generation number to prevent reuse of its messages.
- **Missed changes before a restart**. The host seals the remaining
  MLS changes and their signed evidence to a key derived by prior
  members. It keeps their original dates, positions, sizes, and
  per-receipt account fingerprints with admission positions for access
  checks. These can be matched to accounts the host already knows.
  A follower sees the lookup and the size of each encrypted reply.
  The host drops each change after 30 days or 64 changes across both
  groups, and all of them when the restart headers expire. Reader
  fingerprints disappear with the last change. No old tree, room
  key, conversation or history key is kept for this purpose.
- **Private restart checks**. A continuing device can use its
  previous room binding to check the signed rules and Owner approval
  after the room closes. They expire with the replay headers. The
  lasting receipt names the approval by digest. A follower verifies
  the signed material in transit and discards it. This check reveals
  no successor choices, invitation labels or room keys.
- **Executed succession**. A continuing member can verify the two
  signatures on a transfer, the signed closure and its preceding
  event, and the new roster. The host seals one continuation to
  the requesting device. A follower sees the request and the
  size of the sealed response. No private offer or ticket is
  forwarded. Pending signatures expire with the designation.
  The channel retains the authority links needed for verification.
  The host checks the existing public tree and keeps the signed
  admission head and its scope with the local closure evidence.
  A member checks the ordinary sealed join from verified history.
  No new copy of the invitation goes to reviewers or staff.
  If the successor continued the roster while replacing an identity,
  the sealed link also carries the signed replacement and retirement
  records. The host keeps the reference to the historical signing key
  with that continuation until the channel ends.
  Other private grant changes stay with the parties. A returning
  member may have no record of a cancellation. If the former
  nominee signs a continuation, a dishonest host could conceal
  that cancellation. A known conflict stops verification.
- **History handed to someone who joins**: when a device joins a
  conversation, it sends a key it made for the purpose, and the server
  asks one member's device to hand it the keys of the history the
  channel's rules let newcomers have, sealed to that key. The server
  keeps the key, which account and device it is for, and how many
  times that device was handed history, for a week. It keeps the sealed
  bundle until it gives it to one of the account's devices in the
  conversation, for a week at most. It cannot open the bundle, and it
  does not choose what goes in it: the member's device does, by the
  channel's rules.
- **Closed accounts**: for an account its staff deleted or disabled, the
  closure the server signed: the address, the time and which of the two.
  It is in the account's directory entry for anyone who looks the
  account up, and kept until the account is enabled again.
- **Who made a guest or a Listener a member**: what the channel's Admin
  or Owner signed for it, kept with the membership.
- **Invite-only channels on the public list**: an Owner can put an
  invite-only channel on the server's public list. The server then has
  the name and the short description the Owner wrote, and shows them to
  every account and, with federation on, to the servers it talks to. It
  also keeps who listed the channel and when. The channel's key and what
  is said in it stay unknown to the server.
- **Requests to join a listed channel**: the asker's address, the channel,
  the time, and a random token that the asker's app made, which the
  answer to the request carries back so that the app knows the answer
  is to its own request. The server shows them to the channel's Admins and
  Owners, and deletes each after 30 days, or 24 hours after it was
  answered. It is not told whether a request was accepted or declined.
- **Invite links to invite-only channels**: for each link, a hash of its
  join ticket, the public half of the ticket's key, the room it is for,
  the address of the account that made it, its label as that person
  wrote it, when it ends, how many uses it has left and how many
  accounts joined with it. Not the link, the channel's key or the
  ticket: the server never sees a ticket. When an account joins with a
  link, the server learns that this account joined that room with that
  link. A link that ended is forgotten 30 days later,
  or sooner when the channel has more than 200 that ended. With each
  link the server keeps what its maker's app signed: the same facts,
  the time and the signature. For each member who joined with a link,
  it keeps that signed link and what the member's app signed to join:
  the account's address, the ticket's hash, whether it joined as a
  guest and for how long, whether it joined to listen only, the time,
  and the signature. Both are kept with the membership, and handed to
  the channel's members so that their apps check them. For an
  invitation made by a regular member the host checks the signing
  key against an occupied device and the channel's invitation rules.
  An ordinary invitation needs no guest expiry record.
- **Guest passes**: for a join ticket that is a guest pass, how long it
  makes its holder a member, and the addresses of the accounts that
  joined with it, until the ticket is forgotten. For each guest of an
  invite-only channel, when the membership ends. The channel's members are told
  the addresses of its guests and when each pass ends.
- **Listeners**: a channel's signed rules list a mark of each
  Listener's address, a hash cut to 22 characters, and the addresses of
  the guests and of those who joined to listen that an Admin made full
  members, each with the time. The server keeps the rules. A mark does
  not name the account to someone who does not know the address; the
  server knows the addresses of a channel's members, so it can tell
  whose mark each is. For a join ticket that is
  listen-only, that it is. For each member who joined with one, that
  they did, until the rules list them or an Admin or Owner of the
  channel clears it. The channel's members are told those addresses.
- **Pairing tickets**: for each ticket, a hash of it, who made it, when
  it was made, when it ends and whether it was used. Not the ticket. A
  ticket that ended is forgotten 30 days later. The record of what the
  staff did names who made or revoked a ticket and the domain of each
  server paired with.
- **Contact links**: for each link an account made, a hash of its
  ticket, the account, the label as the person wrote it, when it ends,
  how many uses it has left and how many it gave, and the addresses of
  the people whose contact requests it let through. Not the link or the
  ticket. A contact link lets its holder send that account a contact
  request whatever requests the account takes otherwise. The ticket
  travels inside the sealed request, so the server sees it once, when
  the account's app asks whether it holds, with the sender's address.
  A link that ended is forgotten 30 days later, with those addresses,
  or sooner when the account has more than 200 that ended.
- **Who created each channel**, for the Owners' limit on channels per
  account, and **which accounts opened each channel in the last 30
  days**, with the last time only, for the limit on members per channel
  and for the staff list of public channels. Older ones are forgotten. For
  an invite-only channel they are kept for 365 days, so that a member
  who was away opens it again without a new invite link. When someone
  leaves a channel in their app, or the channel's rules ban them, the
  server forgets that they were a member. That they left, and when, is
  kept for a week, so that a device of theirs that was not connected
  can still say it left the channel's encryption.
- **Blocked channel names** and which channels need a review of
  admissions. At upgrade, the server stops new joins to channels that
  had individual staff exclusions. It discards the individual entries
  and cancels unused invites. The channel's own authorities must
  review the rules. A staff unlock cannot end that review.
- **Channel actions** use public references or a verified report.
  Staff still see a public channel that has been removed from the
  directory. Locking joins cancels outstanding tickets and requests.
  Unlocking does not bring them back. Each suspension has its own
  reference. A private report shows only the holds it can address.
  Private channel ids stay out of the staff list and audit view.
  After deleting a public channel an Admin or server Owner can block
  its former name with the deletion receipt. The receipt expires when
  the audit entry expires or the name is taken again.
- **Account notices** tell an affected member when channel access
  changes or a channel ends. They carry the effective restrictions
  without report details. Only the member's own apps can receive or
  acknowledge them. Delivery survives a disconnect. A final notice
  and earlier undelivered changes expire 30 days after the channel
  ends. Deleting the account removes its local notice queue. The
  host queues closures for following servers in the same transaction
  as deletion. After notice expiry a device can still ask for a
  signed answer about its own copy. This requires keeping a lookup
  digest, host, creation, origin, generation, scope and, when known,
  a digest of the retired group id. These values can link requests
  over time. They include no names of members or joining keys.
- **The servers a channel takes people from**: the domains its staff
  list in its signed rules, and the domains you list for it with
  `channel allow-server`. Neither names a person.
- **Reports** people send the Admins: who sent each, whom or what
  it is about, the conversation, what kind of thing happened, the
  reporter's note, and the items the reporter chose to include. Text is
  kept as plain text and voice messages as plain audio recordings, not
  as the signed or sealed messages, so a report proves nothing about
  who said what. The server's staff see those items and nothing else of
  the conversation: this is the one place where your server holds
  something that was said, and it is there because someone in the
  conversation chose to show it to you. Reports are never logged, and
  are seen only by the server's staff and whoever can read the
  database. What a report held is deleted 90 days after it is resolved
  and at once when its reporter takes it back. That holds for a report
  another server passed on to yours too: that server tells yours when
  its reporter takes it back. A summary without what
  it held stays for 365 days, and the record of what the staff did with
  reports for 730 days. See
  [how long reports are kept](accounts.md#how-long-reports-are-kept).
  With federation on, a report also keeps whether the reporter allows
  your Admins to pass it on to another server's Admins, and
  whether with their address and their note. A report that is passed
  on carries whom or what it is about, what happened, the chosen items
  and the time. It carries the reporter's address and note only if
  they chose that, names nobody else but the reported person, and
  names the conversation only to the server that hosts it. The other
  server learns which server passed it on.
- **Local accounts**: the server keeps, for each account, whether it is
  local to this server and whether the Admins set that. Other servers
  are told nothing about a local account, not even that it exists. See
  [local accounts](accounts.md#local-accounts).
- **Warnings, suspensions and accounts kept out of public channels**:
  what the staff write and decide, never anything a person said. A
  warning's text is kept until one of the person's own apps has it. A
  suspension's end and reason are kept until it ends. The server keeps
  which of its accounts are kept out of public channels, and the
  addresses of other servers' accounts that are kept out of its own
  public channels. The record of what the staff did keeps each action,
  with the warning's text and the reasons, for 730 days. Warnings and
  suspension reasons come from your server, so they are not end-to-end
  encrypted. With federation on, another server learns only that the
  account left a channel, or that it was refused: never the reason.
- **Stored history**: when each stored text or voice message was sent and
  how big it is, for as long as it is kept, but not who sent it or what it
  says.
- **Announcements** that Admins send, which are not end-to-end encrypted:
  the server is their sender.
- **Sign-up notes and bot descriptions**: the note someone writes with a
  sign-up request, and what a bot says it does, which Admins read.

- **Whom each account blocks**: the addresses and the servers whose
  contact requests and channel invites it does not take. The server
  keeps the list to drop those notes. The people blocked are not told.
- **Other servers**, with [federation](operating.md#federation) on: the
  domain of each server yours has talked to, its discovery document, when
  it was first and last seen, and how many requests went each way this
  hour. Those servers see the same of yours, and the IP address its
  requests come from. Federation is off to start with.
- **Lookups and notes across servers**, with federation on: which
  accounts and public channels on other servers your people look up, and
  which of your accounts and public channels each other server asks
  about. Neither server learns who asked. For a contact request or a
  channel invite that crosses servers, both servers see the sender's
  address and whom it is for, as your server does for one that stays on
  it. Neither can read it. The server does not log any of this.
- **Conversations across servers**, with federation on: one server hosts
  each conversation. It sees which accounts on which servers have the
  conversation open, when each sends something or talks, and whether an
  account is invisible, as it does for its own accounts. Voice passes
  through it, encrypted. It does not see the IP
  addresses, the push addresses or the history requests of people on
  other servers: those stay with their own server. When an account
  joins an invite-only channel on another server with an invite link,
  the account's own server passes what the app signed to join to the
  server that hosts the channel. That names the link's join ticket by
  its hash. Neither server is sent the ticket or the channel's key:
  both are in the link, and no server is sent the link. Each server
  keeps the
  stored messages and voice messages for its own people, encrypted. The
  hosting server holds them, encrypted, for a server it cannot reach
  for up to 24 hours, then deletes them. Every server with people in a
  conversation is told when someone starts talking there, so that it
  can send push notifications to its own people. No server can read or
  hear any of it. The hosting server orders changes to the
  conversation's encrypted group, as it does for its own. Each server
  sends the hosting servers it has a live link to a new signed device
  list of each of its accounts, and the closures it signs, unless the
  account is local to it; another server that looks a closed account up
  gets its closure.

## What it cannot see

- **What is said.** Audio, text messages and channels' welcome messages
  are end-to-end encrypted on the devices. The server holds no key that
  opens them, and neither do you, as whoever runs it. It does see, live,
  who sends a message or a nudge to which conversation.
- **People's lists.** Contacts, channels and settings are kept in saved
  data encrypted with the account's key; the server stores only its size.
  Contact requests go to an inbox, encrypted for the person they are sent
  to.
- **What people have read and heard.** Each account's read marks, how
  far it has read and heard each conversation, are encrypted with the
  account's key. The server stores them apart from the lists, with their
  size, rounded up to 1 KiB, and when they were last saved. It sees which
  connection saves them, and when, so it could guess from timing which
  conversation someone just read when only one was busy; it cannot tell
  from the marks themselves. Nobody else is told that anyone read
  anything.
- **Read notes.** While two or more of an account's devices are
  connected, a device that reads or hears something tells the others
  within 2 seconds, in an encrypted note of 256 bytes that the server
  passes on and does not keep. It sees when each note goes, which makes
  that guess from timing sharper, and that the account has more than one
  device connected, as it sees from the connections themselves.
- **Read receipts.** Off unless an account turns them on, and only in
  conversations between two contacts. A receipt goes in the
  conversation's room within 2 seconds of reading or hearing there, so
  the server sees when each account read or heard in which conversation,
  and that it has receipts on. How far it read is encrypted for the two
  accounts. The server keeps the newest receipt of each account in each
  conversation, in place of the one before, until the conversation or
  the account is deleted, and takes at most 60 a minute from an account.
- **Display names and status messages.** Each account's profile is
  encrypted with a key that only its contacts and fellow members get. The
  server stores and hands out the encrypted copy, and knows people only by
  their address. Availability (available, away or busy) travels encrypted
  inside conversations. Someone invisible still has a connection you can
  see, with their rooms open on it; the server only stops telling the
  others in those rooms that they came or went.
- **Key backups** of account keys, which are encrypted with the person's
  recovery key.

## What is on your disk

The database holds the encrypted data above, and the server's own
secrets; see [backups](operating.md#backups). Logs hold logins, that a
staff request was carried out or refused, and failures, never what a
report says or whom it names, never a join ticket or its hash, and
never rooms or who is in them. They
name accounts only at the `debug` level. They hold IP addresses only as
`[logging] addresses` says: failed logins only, to start with. See
[logs](operating.md#logs).

Set the [`[history]`](configuration.md#history) limits to what your
users need: what the server does not keep, it cannot lose.

## What a dishonest server could still do

Being honest with your users includes knowing the limits of the design. A
server, or someone who took it over, could:

- See the metadata listed above, and log it if its code were changed.
- Refuse to pass things on, or hold back updates.
- Hand someone a false key for a person the first time they add that
  contact. To be taken, the false key must be in the server's key log,
  under that person's account, where their own devices find it and tell
  them; and a server that shows two people two different logs is found
  out when their apps compare them. This catches a false key rather
  than stopping it. Comparing safety words, in the apps, shows it too; a
  contact verified that way whose keys change gets a warning, and their
  audio is held.

It could not slip a device of its own into a conversation: each device is
signed for by its account's identity key, and the members' apps take out
any device the account did not sign for.

## When a device returns after channel deletion

The server deletes the channel immediately. It keeps a lookup digest,
host, creation, origin digest, reach, generation and any known MLS
group digest to answer devices that return later. This includes old
rooms after a move. Only final deletion activates those answers.
They remain after the last notice expires and contain no member list
or content. The staff pages and commands cannot search these records.

An app proves possession of the room key for each check. Its home
forwards a remote check over the signed server connection. The host
signs the answer for that request, even if the user has no capacity
row or ticket. It keeps local-only results on the host. A notice by
itself cannot authorize deletion on a device.
