# Hermod server documentation

Hermod is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, text messages and stored history, all end-to-end
encrypted, on a server you host yourself that cannot hear or read what is
said. This is the guide to running that server.

Hermod is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and updates
can still break what came before. Read the
[Very experimental](../README.md#very-experimental) section of the README
before relying on it.

## Guides

- [Installing the server](install.md): the Arch package, other systemd
  Linux, building by hand, the `hermod` user, where files go, the
  service and the ports to open.
- [Configuration](configuration.md): every section and key of
  `hermod.toml`, with its default, and what Owners change from the apps.
- [TLS and the reverse proxy](tls-and-nginx.md): nginx in front for the
  WebSocket and the web pages, the discovery document, QUIC on its own UDP
  port, and its certificate.
- [Accounts and staff](accounts.md): names and passwords, sign-ups,
  server invites, bots, the Owner, Admin and Moderator roles, reports,
  every account command, and two-step verification.
- [Web pages and logging in through the browser](web-pages-and-oauth.md):
  the optional web pages, their scripts and security headers, OAuth for
  other apps and the device grant.
- [Privacy for operators](privacy-for-operators.md): what your server can
  and cannot see, and what is on its disk.
- [Operating a server](operating.md): every command, logs, crashes,
  restarts, backups, upgrading, stored history, announcements, channels,
  federation with other servers, limits and what a server needs.
- [Troubleshooting](troubleshooting.md): when the server will not start,
  the apps cannot reach it, logging in fails, and how to report a problem.

## Elsewhere

- The protocol repository, a git submodule at `protocol/`, holds the
  design: [how the encryption works](../protocol/docs/encryption.md),
  [what the server can and cannot see](../protocol/docs/privacy.md) and
  [logging in](../protocol/docs/login.md).
- The apps have their own guides: the desktop and terminal apps in the
  hermod-client repository's `docs` folder, and the Android app in the
  hermod-android repository's `docs` folder.
- Building and changing the server: [CONTRIBUTING.md](../CONTRIBUTING.md).

## How Hermod is made

Much of Hermod's code and documentation is written with AI coding
tools, directed by its maintainer, a programmer who uses a screen reader
every day. The maintainer reviews the AI's changes before they go in, and
changes are formatted, linted and tested on Windows and Linux before they
are committed. Security-sensitive parts are built on established
libraries instead of being written from scratch, and AI reviews of the
design and code are run along the way, but none of that replaces an
independent audit.

AI can get things wrong in ways that are not obvious, including in
security code. If something looks wrong, reads oddly or does not work
with your screen reader, please report it.

If software made with AI is not for you, that is completely fine, and no
hard feelings.

## Getting help

[Report problems on GitHub](https://github.com/CatsAreCool710/heimdall-server/issues).
See [reporting a problem](troubleshooting.md#reporting-a-problem) for
what to include.

## License

The server is free software under the GNU Affero General Public License,
version 3 or later ([LICENSE](../LICENSE)). You may use, change and share it.
If you share a changed version, or let people use a changed server over a
network, you must offer them its source code under the same license. The
protocol crates, in `protocol/`, are under the MIT license or the Apache
License, version 2.0, at your choice. The server comes with no warranty of
any kind.

The documentation, in `docs/`, is under the Creative Commons Attribution
4.0 International license ([LICENSE](LICENSE)): anyone may share and adapt it,
crediting Jeremiah Ticket and the Hermod contributors. Code examples in
it, such as configuration and commands, may also be used under the
server's license.

Copyright 2026 Jeremiah Ticket and the Hermod contributors.
