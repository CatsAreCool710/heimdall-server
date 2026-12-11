# Installing the server

The server is one program, `heimdall-server`. It is built for Linux with
systemd and runs there as a service under its own user. It also runs on
Windows, which is handy for trying it out, but the packaging, the service
and these instructions are for Linux.

Whichever way you install it, you then need nginx in front for TLS (see
[TLS, nginx and QUIC](tls-and-nginx.md)) and an admin account (see
[Accounts, sign-ups and admins](accounts.md)).

## What you need

- A Linux machine with systemd. The defaults suit a few thousand people on
  2 cores and 2 GB of memory; see [what a server needs](operating.md#what-a-server-needs).
- A domain for your users' addresses, such as `example.org` in
  `kim@example.org`, and a host name for the server itself, which may be
  the same or another, such as `heimdall.example.org`.
- To build: Rust 1.91 or newer (from your distribution or rustup), git
  and a C compiler.
  - Arch: `pacman -S rust git base-devel`
  - Debian or Ubuntu: `apt install cargo git build-essential pkg-config`

## Getting the source

The protocol is a git submodule, so clone with it:

```sh
git clone --recursive https://git.example.org/heimdall-server.git
cd heimdall-server
```

In a clone made without `--recursive`, fetch it with:

```sh
git submodule update --init
```

## Arch Linux package

```sh
cd packaging/arch
makepkg -si
```

The package builds the server from your checkout, runs the tests, and
installs:

| What | Where |
|------|-------|
| The program | `/usr/bin/heimdall-server` |
| The systemd unit | `/usr/lib/systemd/system/heimdall.service` |
| The `heimdall` user (sysusers) | `/usr/lib/sysusers.d/heimdall.conf` |
| Its directories (tmpfiles) | `/usr/lib/tmpfiles.d/heimdall.conf` |
| A starting config | `/etc/heimdall/heimdall.toml` |
| The sample nginx site, certbot deploy hook, README and the protocol's privacy and encryption documents | `/usr/share/doc/heimdall-server/` |

The starting config has the domain `example.org` and keeps the database
at `/var/lib/heimdall/heimdall.db`. Pacman treats it as a backup file, so
your edits are kept across upgrades. The program built by the package
reads `/etc/heimdall/heimdall.toml` when no other config is named.

After installing, the package prints the first steps:

1. Set your domain in `/etc/heimdall/heimdall.toml`, then run
   `heimdall-server config check`.
2. Add yourself as an admin, as the server's own user:
   `sudo -u heimdall heimdall-server user add yourname --admin`
3. `sudo systemctl enable --now heimdall`
4. Put nginx in front for TLS.
5. Open UDP port 7373 for QUIC.

After an upgrade, restart the service to use the new version:

```sh
sudo systemctl restart heimdall
```

## Other systemd Linux: the install script

```sh
scripts/install.sh heimdall.example.org
```

Run it as yourself; it asks for `sudo` when it installs. The argument is
the domain your users are addressed under. The script:

1. Fetches the protocol submodule if it is missing, and builds the server
   (packaged builds read `/etc/heimdall/heimdall.toml` by default).
2. Installs the program to `/usr/bin/heimdall-server`, and the sysusers,
   tmpfiles and systemd files to `/usr/lib`.
3. Creates the `heimdall` user and its directories.
4. Writes `/etc/heimdall/heimdall.toml` for your domain, with the database
   at `/var/lib/heimdall/heimdall.db`, unless that file already exists, in
   which case it is kept.
5. Reloads systemd and prints the next steps.

`scripts/package-linux.sh` makes a release archive,
`dist/heimdall-server-VERSION-linux-ARCH.tar.gz`, with the built program,
the install script and the packaging files. Unpack it on the server and
run `scripts/install.sh DOMAIN` from inside: it installs the program in
the archive instead of building one.

## By hand

The steps are also at the top of `packaging/systemd/heimdall.service`:

```sh
cargo build --release -p heimdall-server-bin
sudo install -m 755 target/release/heimdall-server /usr/bin/
sudo install -m 644 packaging/systemd/heimdall.sysusers /usr/lib/sysusers.d/heimdall.conf
sudo install -m 644 packaging/systemd/heimdall.tmpfiles /usr/lib/tmpfiles.d/heimdall.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo heimdall-server --config /etc/heimdall/heimdall.toml config init --domain example.org
sudo install -m 644 packaging/systemd/heimdall.service /etc/systemd/system/
```

Then set `path = "/var/lib/heimdall/heimdall.db"` in the `[database]`
section of `/etc/heimdall/heimdall.toml`, add an admin and start it:

```sh
sudo -u heimdall heimdall-server --config /etc/heimdall/heimdall.toml user add yourname --admin
sudo systemctl enable --now heimdall
```

A program built this way reads `heimdall.toml` in the current folder by
default, so give it `--config` (or set `HEIMDALL_CONFIG`). The unit sets
`HEIMDALL_CONFIG=/etc/heimdall/heimdall.toml` for the service. To build in
that default, as the package and install script do, set
`HEIMDALL_DEFAULT_CONFIG` at build time:

```sh
HEIMDALL_DEFAULT_CONFIG=/etc/heimdall/heimdall.toml cargo build --release -p heimdall-server-bin
```

## Trying it out without installing

From a folder of your choice:

```sh
heimdall-server config init --domain heimdall.test
heimdall-server user add yourname --admin
heimdall-server
```

`config init` writes a commented `heimdall.toml` in the current folder,
and the database is made beside it. The server then speaks plain HTTP on
`127.0.0.1:7373` and QUIC on UDP port 7373. The apps connect to a name
ending in `.test` or `.localhost`, to `localhost` or to a private IP
address without TLS, which is what makes a test server like this usable;
see the client documentation on logging in.

## The `heimdall` user and file locations

The server runs as its own system user, `heimdall`, which owns only the
database and log folders. The config belongs to root and is readable by
the server's group.

| Path | Owner and mode | Holds |
|------|----------------|-------|
| `/etc/heimdall/` | root, group heimdall, 0750 | The config folder |
| `/etc/heimdall/heimdall.toml` | root, group heimdall, 0640 | The config |
| `/etc/heimdall/tls/` | root, group heimdall, 0750 | The QUIC certificate copied by the certbot deploy hook, if you use it |
| `/var/lib/heimdall/` | heimdall, 0700 | The database, `heimdall.db`, and its `-wal` and `-shm` files |
| `/var/log/heimdall/` | heimdall, 0700 | Log files, only if `[logging] directory` points here |

The server, and every command that opens the database, refuse to run as
root: a server running as root could do far more harm if broken into, and
a database file made by root would lock the service out of it. Run the
account commands as the server's user:

```sh
sudo -u heimdall heimdall-server user list
```

`HEIMDALL_ALLOW_ROOT=1` overrides this, for containers that have no other
user. `config init` and `config check` do not open the database for
writing and may be run as root.

## The service

The unit, `heimdall.service`, runs `heimdall-server serve` as the
`heimdall` user. Logs go to the journal:

```sh
journalctl -u heimdall -f
```

It is locked down: the file system is read-only apart from the database
and log folders, it has no privileges, and only the system calls an
ordinary service needs. See what is left with:

```sh
systemd-analyze security heimdall
```

Its limits are 1 GiB of memory (`MemoryMax=1G`), 512 tasks and 65,536
open files. If it is stopped for going over its memory, crashes, or
hangs (the unit is `Type=notify` with `WatchdogSec=30`: the server tells
systemd when it is ready and pings it while it runs), systemd starts it
again, waiting a little longer each time (from 2 seconds up to a minute
on systemd 254 and later), and never gives up. Change these with
`systemctl edit heimdall`; see [large servers](operating.md#large-servers).

Stopping or restarting it tells connected apps the server is restarting;
they keep their sessions and reconnect by themselves. `systemctl reload
heimdall` makes it read the log level again. See
[stopping and restarting](operating.md#stopping-and-restarting) and
[logs](operating.md#logs).

To listen on a port below 1024 without nginx, the unit's comments say
which capability lines to add. With nginx in front, as recommended, the
server needs none.

## Ports to open

| Port | Protocol | For |
|------|----------|-----|
| 443 | TCP | nginx: the WebSocket, the web pages and the discovery document |
| 443 | UDP | Only if your nginx serves HTTP/3 |
| 7373 | UDP | QUIC, which the apps try first |

The server's own TCP port, 7373 on `127.0.0.1` by default, stays closed to
the outside: nginx reaches it on the machine itself.

## Building without the web pages

The web pages and OAuth are in their own crate, built in by default. For
a server with no web code at all:

```sh
cargo build --release -p heimdall-server-bin --no-default-features
```

Such a server ignores the `[web]` section, and says so in its log if the
config turns the pages on. See [Web pages and OAuth](web-pages-and-oauth.md).

## The password script for the web pages

The web pages check passwords with OPAQUE in the browser, using the
protocol's Rust code compiled to WebAssembly. The built files are
committed in `crates/heimdall-web/assets`, so building the server does not
need anything more. Only after changing `heimdall-opaque` or
`heimdall-opaque-wasm` run `scripts/build-wasm.sh`, which adds the
`wasm32-unknown-unknown` target, installs `wasm-bindgen-cli` 0.2.130 into
the build folder if it is missing, and writes `opaque.js` and
`opaque_bg.wasm` to `crates/heimdall-web/assets`; commit what it writes.

## Running the tests

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database
and talk to it as the apps do. To check the server builds without its web
pages:

```sh
cargo clippy -p heimdall-server-bin --no-default-features
```
