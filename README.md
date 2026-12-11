# Heimdall server

The server for Heimdall, a privacy-first push-to-talk app: channels and
contacts, live voice with talk tones, end-to-end encrypted, on a server you
host yourself that cannot hear what is said.

## Very experimental

Heimdall is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and its
protocol, database and saved files still change in ways that break what
came before: an update can mean setting passwords again, linking devices
again and losing local history. Don't rely on it yet to keep anything
private or to reach anyone when it matters. It's written with AI help; see
[How Heimdall is made](#how-heimdall-is-made).

## What the server does

It relays live push-to-talk audio between the devices in a conversation,
keeps accounts and logins (passwords checked with OPAQUE, so the server
never sees them), keeps sealed text messages and voice turns for a while
for people who were away, and serves the discovery document the apps find
it by. Everything said is end-to-end encrypted on the devices; the server
holds no key that opens it. Optional web pages handle signing up, logging
in, accounts and administration, and OAuth for other apps.

## Layout

- `crates/heimdall-server`: the server itself, as a library: the relay,
  accounts, the database and the discovery document.
- `crates/heimdall-web`: the optional web pages and OAuth for apps.
- `crates/heimdall-opaque-wasm`: the OPAQUE password client compiled to
  WebAssembly for the web pages; its built files are committed in
  `crates/heimdall-web/assets`.
- `crates/heimdall-server-bin`: the `heimdall-server` program, with the
  web pages unless built without them.
- `protocol/`: the wire protocol and encryption shared with the clients, a
  git submodule (the heimdall-protocol repository).
- `packaging/`: the Arch package, the systemd unit, user and directories,
  a sample nginx site and a certbot deploy hook.
- `scripts/install.sh`: builds and installs the server as a service on any
  systemd Linux.
- `docs/`: the documentation.

## Quick start

On Arch Linux, from a clone made with `git clone --recursive`:

```sh
cd packaging/arch
makepkg -si
```

Set your domain in `/etc/heimdall/heimdall.toml`, then:

```sh
heimdall-server config check
sudo -u heimdall heimdall-server user add yourname --admin
sudo systemctl enable --now heimdall
```

Then put nginx in front for TLS and open UDP port 7373 for QUIC. Other
systemd Linux, building by hand, and all of that are in the
[installation guide](docs/install.md).

## Tests

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database
and talk to it as the apps do.

## Documentation

Start at the [documentation index](docs/index.md). In it:

- [Installing the server](docs/install.md)
- [Configuration](docs/configuration.md)
- [TLS, nginx and QUIC](docs/tls-and-nginx.md)
- [Accounts, sign-ups and admins](docs/accounts.md)
- [Web pages and OAuth](docs/web-pages-and-oauth.md)
- [Operating a server](docs/operating.md)
- [Privacy for operators](docs/privacy-for-operators.md)
- [Troubleshooting](docs/troubleshooting.md)

How the encryption works and what the server can see are in the protocol
repository: [encryption](protocol/docs/encryption.md),
[privacy](protocol/docs/privacy.md) and [logging in](protocol/docs/login.md).

## How Heimdall is made

Much of Heimdall's code and documentation is written with AI coding tools,
mainly Claude, directed by its maintainer, a programmer who uses a screen
reader every day. The maintainer reviews the AI's changes before they go in,
and changes are formatted, linted and tested on Windows and Linux before
they're committed. Security-sensitive parts are built on established
libraries (OpenMLS, SFrame, OPAQUE, WebAuthn, SQLCipher and others) rather
than written from scratch, and AI reviews of the design and code are run
along the way, but none of that replaces an independent audit.

AI can get things wrong in ways that aren't obvious, including in security
code. If something looks wrong, reads oddly or doesn't work with your screen
reader, please report it.

If software made with AI isn't for you, that's completely fine, and no hard
feelings.

## Licence

The server is free software under the GNU Affero General Public
License, version 3 only ([LICENSE](LICENSE)). You may use, change and
share it. If you share a changed version, or let people use a changed
server over a network, you must offer them its source code under the
same licence. The protocol crates (`protocol/`) are under the Apache
License, version 2.0.

## Contributing

See `CONTRIBUTING.md`: setting up (`scripts/setup-dev.sh`), the `dev` and
`main` branches, commit messages, the checks that run before each push and
in CI, versions, the changelog and releases.
