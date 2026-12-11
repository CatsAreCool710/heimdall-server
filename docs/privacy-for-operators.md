# Privacy for operators

Heimdall is built so that what it would be most tempting for a server to
snoop on is not there to snoop on. This page is a short guide for the
person running the server. The full design, and the complete list of what
a server sees, is in the protocol's
[privacy design](../protocol/docs/privacy.md), especially
[What the server sees](../protocol/docs/privacy.md#what-the-server-sees);
how the encryption works is in
[how Heimdall encrypts talk](../protocol/docs/encryption.md).

None of this has had an independent audit. Treat it as the design's
intent, not a guarantee.

## What your server can see

- **Accounts and logins:** who has an account, when they log in, from
  which IP address while connected, how many devices they have, and
  whether they use an authenticator app or passkeys. Not their passwords:
  logins use OPAQUE, so the server never sees one.
- **Who talks to whom:** like other chat servers, it knows who is
  connected and which conversations they are in, and so who talks with
  whom and when, and for how long someone talks. It keeps that in memory
  only and does not log it, using it to pass conversations on and keep
  banned people out of channels.
- **Public channels:** their names, rules and staff, and who is in them.
- **Invite-only channels:** that they exist, their staff, rules and bans,
  and who is in them while connected, but not their names.
- **Who made each channel,** for the owners' limit on channels per
  account (channels from before this was kept say nobody), and **which
  accounts opened each channel in the last 30 days**, with the last time
  only, for the limit on members per channel and for staff's list of
  channels. Older ones are forgotten.
- **Accounts blocked from a channel** by the server's moderators, and
  **blocked channel names**.
- **Reports** people send the moderators: who sent each, whom it is
  about, the conversation, what the reporter says, and any copy of what
  was said that they chose to include. That copy is plain text, not the
  signed message: it proves nothing about who said what. Reports are kept
  until a moderator dismisses them (at most the newest 1,000), never
  logged, and seen only by the server's staff.
- **Stored history:** when each stored text or voice message was sent and
  how big it is, for as long as it is kept, but not who sent it or what it
  says.
- **Announcements** you send, which are not end-to-end encrypted: the
  server is their sender.

## What it cannot see

- **What is said.** Audio, text messages and channels' welcome messages
  are end-to-end encrypted on the devices. The server holds no key that
  opens them, and neither do you as whoever runs it. It does see, live,
  who sends a message or a nudge to which conversation.
- **People's lists.** Contacts, channels and settings are kept in saved
  data encrypted with the account's key; the server stores only its size.
  Contact requests go to an inbox, encrypted for the person they are sent to.
- **Display names and status messages.** Each account's profile is encrypted
  with a key only its contacts and fellow members get; the server stores
  and hands out the encrypted copy, and knows people only by their address.
  Availability (available, away, busy) travels encrypted inside
  conversations. Someone invisible still has a connection you can see,
  and their rooms open on it; the server only stops telling the others in
  those rooms that they came or went.
- **Key backups** of account keys, which are encrypted with the person's
  recovery key.

## What is on your disk

The database holds the encrypted data above, plus the server's own secrets;
see [backups](operating.md#backups). Logs hold logins, staff actions and
failures (never what a report says, nor whom it names), with IP addresses only as `[logging] addresses` says (failed
logins only, by default); never rooms or who is in them. Set the
`[history]` limits to what your users need: anything the server does not
keep, it cannot lose.

## What a dishonest server could still do

Being honest with your users includes knowing the limits of the design. A
server, or someone who took it over, could:

- see the metadata listed above, and log it if its code were changed;
- refuse to pass things on, or hold back updates;
- hand someone a false key for a person the first time they add that
  contact. Comparing safety words, in the apps, shows it; a contact
  verified that way whose keys change gets a warning and their audio is
  held.

It could not slip a device of its own into a conversation: each device is
signed for by its account's identity key, and the members' apps take out
anyone the account did not sign for.
