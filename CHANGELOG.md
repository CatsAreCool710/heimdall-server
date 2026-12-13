# Changelog

What changed in each release of the Heimdall server. Each version starts with Breaking changes, what stops working with older apps or servers, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each; the [documentation](docs/index.md) has the details. Dev builds also list their own commits. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] Unreleased

### Breaking changes

- The server needs apps of the same release. Before version 1.0, the protocol changes between releases while its version on the wire stays 1, so older apps may be refused, or work only in part.

### Upgrading

- From a dev build: the server updates its database when it starts, after copying it beside itself (`backup_before_migrate` in `[database]`, on by default). Stop the server before restoring a copy.
- The `[channels]` section is new; every setting in it has a default, so a configuration without it keeps working.
- Update the server first, then the apps.

### Added

- Accounts with closed, by-approval or open sign-ups, server invites, OPAQUE password logins with optional two-step verification, login links, device codes, and a login link for another device asked for from an app.
- One logged-in connection per device for the account and its conversations, end-to-end encrypted: the server knows who is in which channel, so bans hold, but never what is said.
- Push-to-talk voice, messages, nudges, replies, reactions and stored history, sealed so only members can read them, with how much is kept set by the server and each channel.
- Server staff roles, Owner, Admin and Moderator, each allowed what its role may do, with `user add --moderator`, `user make-moderator` and `user remove-moderator`; owners change the server's settings and its name from the apps.
- Channel staff levels, Owner, Admin and Moderator: kicks and taking the floor only against someone below, the welcome message for admins, and moving a channel or Delete channel for its owner, which ends its conversation too.
- A talk time limit for the whole server, from 15 seconds to 10 minutes, which channels can make shorter.
- Reports: anyone can report someone to the server's moderators; reports are kept until dismissed and never logged.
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

### Changed

- The server is under the GNU Affero General Public License, version 3 or later, instead of version 3 only, and the protocol crates it is built on under the MIT license or the Apache License, version 2.0, at your choice.

### Fixed

- `heimdall-server user delete --help` says in plain words what is deleted, instead of "vault".
- The sample config and the systemd unit point to "Large servers" in docs/operating.md, where it is, instead of the README.
- `user make-admin` no longer says the role takes effect after logging in again: like the other role commands, it says a running server gives it to the person's open apps within 30 seconds.
- A message of the day from `motd_file` is held to the same 2,000 characters as `motd`: a longer one stops the server starting, with "server.motd_file PATH is longer than 2000 characters".
- Accounts made by a dev build older than migration 14 can log in and be found by `heimdall-server user` again: the server fills in the form their name is compared by each time it opens the database, and logs two such accounts that are now one name.
- A Heimdall app's login through the browser becomes one of the account's devices and is used up once logged in with, as a login link is, so a first device sets up its keys and stays logged in.
