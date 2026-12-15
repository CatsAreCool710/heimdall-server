# Hermod server

The server for Hermod, a privacy-first push-to-talk app: channels and
contacts, live voice with talk tones, end-to-end encrypted, on a server
you host yourself that cannot hear what is said.

## Very experimental

Hermod is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and its
protocol, database and saved files still change in ways that break what
came before: an update can mean setting passwords again, linking devices
again and losing local history. Do not rely on it yet to keep anything
private or to reach anyone when it matters. It is written with AI help;
see [How Hermod is made](#how-hermod-is-made).

## What the server does

It relays live push-to-talk audio between the devices in a conversation,
keeps accounts and logins (passwords are checked with OPAQUE, so the
server never sees them), keeps encrypted text and voice messages for a
while for people who were away, and serves the discovery document the apps
find it by. Everything said is end-to-end encrypted on the devices; the
server holds no key that opens it. Optional web pages handle signing up,
logging in, accounts and running the server, and OAuth for other apps.

## Layout

- `crates/hermod-server`: the server itself, as a library: the relay,
  accounts, the database and the discovery document.
- `crates/hermod-web`: the optional web pages and OAuth for apps.
- `crates/hermod-opaque-wasm`: the OPAQUE password code compiled to
  WebAssembly for the web pages. Its built files are kept in
  `crates/hermod-web/assets`.
- `crates/hermod-server-bin`: the `hermod-server` program, with the
  web pages unless it is built without them.
- `protocol/`: the wire protocol and encryption shared with the apps, a
  git submodule (the hermod-protocol repository).
- `packaging/`: the systemd unit, user and folders, a sample nginx site
  and a certbot deploy hook. The Arch packages are in their own
  repository, [hermod-pkgbuilds](https://github.com/CatsAreCool710/hermod-pkgbuilds).
- `scripts/install.sh`: builds and installs the server as a service on any
  systemd Linux.
- `docs/`: the guides for running a server.

## Quick start

On Arch Linux, with the package from
[hermod-pkgbuilds](https://github.com/CatsAreCool710/hermod-pkgbuilds)
(there is no stable release yet, so the newest dev build):

```sh
git clone https://github.com/CatsAreCool710/hermod-pkgbuilds.git
cd hermod-pkgbuilds/hermod-server-dev-bin
makepkg -si
```

Set your domain in `/etc/hermod/hermod.toml`, then:

```sh
hermod-server config check
sudo -u hermod hermod-server user add yourname --owner
sudo systemctl enable --now hermod
```

Then put nginx in front for TLS, and open UDP port 7373 for QUIC. Other
systemd Linux, building by hand, and each of these steps are in
[Installing the server](docs/install.md).

## Tests

The server builds with Rust 1.95 or later.

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database,
and talk to it as the apps do.

## Documentation

Start at the [documentation index](docs/index.md). The guides:

- [Installing the server](docs/install.md)
- [Configuration](docs/configuration.md)
- [TLS and the reverse proxy](docs/tls-and-nginx.md)
- [Accounts and staff](docs/accounts.md)
- [Web pages and logging in through the browser](docs/web-pages-and-oauth.md)
- [Privacy for operators](docs/privacy-for-operators.md)
- [Operating a server](docs/operating.md)
- [Troubleshooting](docs/troubleshooting.md)

How the encryption works and what the server can see are in the protocol
repository: [encryption](protocol/docs/encryption.md),
[privacy](protocol/docs/privacy.md) and [logging in](protocol/docs/login.md).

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

[Report problems on GitHub](https://github.com/CatsAreCool710/hermod-server/issues).
See [reporting a problem](docs/troubleshooting.md#reporting-a-problem) for
what to include.

## License

The server is free software under the GNU Affero General Public License,
version 3 or later ([LICENSE](LICENSE)). You may use, change and share it. If
you share a changed version, or let people use a changed server over a
network, you must offer them its source code under the same license. The
protocol crates, in `protocol/`, are under the MIT license or the Apache
License, version 2.0, at your choice. The server comes with no warranty of
any kind.

The documentation, in `docs/`, is under the Creative Commons Attribution
4.0 International license ([docs/LICENSE](docs/LICENSE)): anyone may share and adapt it,
crediting Jeremiah Ticket and the Hermod contributors. Code examples in
it, such as configuration and commands, may also be used under the
server's license.

Copyright 2026 Jeremiah Ticket and the Hermod contributors.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): setting up
(`scripts/setup-dev.sh`), the `dev` and `main` branches, commit messages,
the checks that run before each push and in CI, versions, the changelog
and releases.
