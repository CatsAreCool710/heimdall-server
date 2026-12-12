# Changelog

What changed in each release of the Heimdall server. Each version starts with Breaking changes, what stops working with older apps or servers, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each; the [documentation](docs/index.md) has the details. Dev builds also list their own commits. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] Unreleased

### Breaking changes

- The server needs apps of the same release. Before version 1.0, the protocol changes between releases while its version on the wire stays 1, so older apps may be refused, or work only in part.
- A channel's staff on another server sign the deletion of someone's item for that item, by its hash. A server from before this refuses such a deletion from a newer app, and this server refuses one from an older app.

### Upgrading

- From a dev build: the server updates its database when it starts, after copying it beside itself (`backup_before_migrate` in `[database]`, on by default). Stop the server before restoring a copy.
- The `[channels]` section is new; every setting in it has a default, so a configuration without it keeps working.
- The `[reports]` section is new; every setting in it has a default, so a configuration without it keeps working.
- Reports that were waiting before this update are kept. Each gets a new id, its reason becomes its note, and what it quoted becomes its one item. Their reporters are not told when they are resolved.
- The `[federation]` section is new and off by default. To turn federation on, also pass `/s2s/` through nginx, with the WebSocket at `/s2s/1/ws` in a location of its own, and pass `/.well-known/heimdall` on from the people's domain instead of serving a copy. Talking across servers needs `[quic]` on, and its UDP port, 7373 by default, open to other servers.
- Contact requests and channel invites that were waiting in inboxes before this update can no longer be read by the apps, because invitations now name the server that hosts the conversation. Ask people to send them again.
- Update the server first, then the apps.

### Added

- Accounts with closed, by-approval or open sign-ups, server invites, OPAQUE password logins with optional two-step verification, login links, device codes, and a login link for another device asked for from an app.
- One logged-in connection per device for the account and its conversations, end-to-end encrypted: the server knows who is in which channel, so bans hold, but never what is said.
- Push-to-talk voice, messages, nudges, replies, reactions and stored history, sealed so only members can read them, with how much is kept set by the server and each channel.
- Server staff roles, Owner, Admin and Moderator, each allowed what its role may do, with `user add --moderator`, `user make-moderator` and `user remove-moderator`; owners change the server's settings and its name from the apps.
- Channel staff levels, Owner, Admin and Moderator: kicks and taking the floor only against someone below, the welcome message for admins, and moving a channel or Delete channel for its owner, which ends its conversation too.
- A talk time limit for the whole server, from 15 seconds to 10 minutes, which channels can make shorter.
- Reports: anyone can report a person or a channel to the server's admins, with what happened, a note, and the items they chose to include as plain text and plain recordings. Reports are never logged and never hold a signed message. A reporter can take a report back, and is told once when the moderators have looked at it, never what they did.
- Operator commands for reports: `report list` by whom they are about, `report show ID` with `--save-audio DIR`, `report resolve ID acted|no-action|false`, `report delete ID`, `user no-reports NAME` and `user reports-ok NAME`.
- A record of what the staff did with reports, in `audit list`.
- The web pages `/admin/reports` and `/admin/reports/ID`, for owners, admins and moderators: the list `report list` prints, each report as `report show` prints it, and forms to resolve it, pass it on, delete it, download a recording, and warn, suspend or restrict the account it is about. `/admin/accounts/NAME` has the same account forms for any account, and the `/admin` page's account list links to it and says who is suspended or kept out of public channels. No script runs on these pages. Opening a report and downloading a recording are recorded.
- A report the server does not take is answered by its id, with the reason, so that the app can keep it as a draft.
- A second report from the same account about the same person or channel within a day is added to the first, while that one is open: its new items and its note. The staff read one report.
- Warnings, suspensions and keeping an account out of public channels. A moderator warns an account, and its apps show the warning once. An admin suspends an account for one minute to five years: it cannot log in, is not in the directory, and is told until when and why. A moderator keeps an account out of public channels, wherever they are hosted, or an account of another server out of this server's public channels. Staff act on nobody at their own role or above. Operator commands: `user warn NAME TEXT`, `user suspend NAME --for TIME [--reason TEXT]`, `user unsuspend NAME`, `user restrict NAME [--reason TEXT]` and `user unrestrict NAME`, each with `--report ID` where it answers a report. `user list` shows who is suspended and who is kept out.
- `audit list` also records warnings, suspensions, accounts kept out of public channels, and `user disable` and `user enable`.
- A new `[reports]` section: how long reports, their summaries and the record are kept (`keep_days`, `open_days`, `summary_days`, `audit_days`), how many one account may send (`per_hour`, `per_day`), and the largest report (`max_bytes`). An account made in the last day sends one report a day.
- Channel rules in a new `[channels]` section: who may make public and invite-only channels, channels per account, members per channel, and public channels everyone joins, none by default.
- Moderation tools for staff: every channel with its owners and members, closing a channel, removing someone from one or letting them back in, and blocked channel names.
- Bot marks that admins approve, announcements, the message of the day, and restarts planned ahead and told to everyone in time.
- Web pages with no JavaScript for accounts and admins, optional at build time, and OAuth 2 for other apps, with scoped tokens that the account page lists and logs out.
- QUIC first, on its own UDP port, with the WebSocket as the fallback; TLS 1.3 with post-quantum key exchange, with a certificate from an authority or one the server makes and pins.
- Push notifications for phones through a push app of the person's choice.
- Stopping gracefully, crash reports, and a copy of the database before each update; the schema as migrations.
- Proxies may name the client's address in `X-Forwarded-For` or `Forwarded`.
- Runs as its own system user and refuses to run as root, with a locked down systemd unit, an Arch package, an install script and a Linux download.
- Each build's version, commit and protocol, in `heimdall-server --version`.
- Documentation for operators, in docs/.
- Federation, off by default: the server's signing keys, published in the discovery document, replaced every year and revocable; signed requests between servers under `/s2s/1`; allow and block lists with a block file, and limits for each server; and `federation list`, `block`, `allow`, `unblock`, `forget`, `rotate-key`, `revoke-key` and `ping`.
- Across servers, with federation on: people look up accounts and public channels on other servers through their own, and contact requests and channel invites reach people there. Limits for each in `[federation.limits]`: `lookups_per_minute`, `notes_per_minute` and `notes_per_sender_per_minute`.
- Conversations across servers, with federation on: people on two servers share contacts' conversations and channels with messages, nudges, status and stored history. One server hosts each conversation and the others pass their people's requests on over one WebSocket for each pair of servers, at `/s2s/1/ws`. Each server keeps the encrypted history for its own people, and push addresses never leave a device's own server.
- Channel staff across servers, with federation on: a channel's owners, admins and moderators act from any server. What they sign for one request names the hosting server, their address and the time, and the hosting server takes each signature once, within 2 minutes of its clock. A server also keeps its own people out of a channel on another server that bans them. A channel's rules can ban a whole server, written `@example.net`, and rules that ban a bare name are refused: "A ban names a whole address, like kim@example.org, or a whole server, like @example.org."
- Talking across servers, with federation on: the server that hosts a conversation gives the floor to people on any server and passes each talker's audio on, one copy for each other server, over a QUIC voice link between the two servers, on the same UDP port the apps use. A lost packet costs the audio in it and never holds up the audio behind it. The link is opened with a one-use ticket from a signed request, `/s2s/1/quic-ticket`, and audio never goes over the WebSocket between servers: without QUIC, nobody talks across them. A talker's own server plays the audio to its own people without that detour. Stored voice messages reach every server with people in the conversation, and each server pushes to its own devices when someone starts talking, told by the hosting server on the link or at `/s2s/1/wake`.
- A server that cannot be reached misses nothing for 24 hours: the hosting server holds what a conversation keeps for it, encrypted, and its people are told of a gap when something had to be dropped. New limits under `[federation.limits]`: `link_requests_per_second` (100), `link_connections` (2000) and `queue_megabytes` (64).
- Which servers a channel takes people from, with federation on: a channel with a list takes people only from the servers on it. Its owners and admins set the list in the channel's signed rules, and the operator sets one for a public channel with `channel servers`, `channel allow-server`, `channel remove-server` and `channel any-server`. The server refuses people of a server that is left out, puts them out when a list changes, stops sending that server the channel's conversation, tells it to delete what it kept, and answers its lookups of the channel as if there were none.
- Reports across servers, with federation on: a report says whether the reporter lets the admins pass it on to the admins of the server the reported person or channel is on, or of the server that hosts the conversation, and whether with the reporter's address and note. Moderators pass one on from the apps, and operators with `heimdall-server report forward ID`. It crosses in a signed request with the items the reporter chose, as plain text and plain recordings, never with a signed message. The reporter's own items say "The reporter" unless they chose to be named, and everyone else's but the reported person's say "Another member". A report from another server is kept with the server it came from, held to the sizes of any report, kept once if it is sent twice, and each server is held to `federation.limits.reports_per_hour`.
- `heimdall-server federation block-account ADDRESS` cuts one account on another server off: its contact requests and channel invites are dropped, this server's people cannot send it any and are told "Your server does not talk to ADDRESS.", and it opens no conversation this server hosts. `federation unblock-account ADDRESS` undoes it. It does not reach conversations that other servers host, because a server is not told who else is in those, and it does not stop lookups, because a lookup does not say who asks.
- Limits on what a server that hosts conversations for your people may send to yours, under `[federation.limits]`: `hub_events_per_second` (500), `hub_kilobytes_per_second` (1024) and `hub_deliveries_per_minute` (6000). Stored messages past a limit stay with that server, which sends them again. A server that sends more room events or bytes than allowed has its link closed and opened again after a minute, and the log says which limit it was.
- A limit on what one server sends over its link, `federation.limits.link_kilobytes_per_second`. A server that is refused 200 times in a minute on its link loses the link for 5 minutes, and the log says so.
- Blocking: an account can block a person or everyone on another server, and the server drops their contact requests and channel invites without telling them. Blocking a server with `federation block` also deletes its waiting notes and what was kept of its accounts.

### Fixed

- Changing the password no longer logs out the device that changed it. The server's check of logged-in connections, every 30 seconds, could fall between the change and its own note of it, and then treated that device as one of the others.
- A server that hosts conversations numbers what it sends to other servers from the time it starts, so a database that was put back from a copy, or made anew, no longer sends under numbers the other servers have passed, which they dropped. If its clock was behind too, it numbers what waits anew when another server says it has later numbers.
- A Heimdall app's login through the browser becomes one of the account's devices and is used up once logged in with, as a login link is, so a first device sets up its keys and stays logged in.

### Security

- A deletion that a channel's staff ask for from another server deletes only the item they signed for. Their own server passes the request on and names the item by number; it could point the deletion at another item of the channel before, and cannot now.
