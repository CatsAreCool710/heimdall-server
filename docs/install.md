# Installing the server

The server is one program, `heimdall-server`. It is made for Linux with
systemd, and runs there as a service under its own user. It also runs on
Windows, for trying it out, but the packaging, the service and this guide
are for Linux.

However you install it, you then need nginx in front for TLS (see
[TLS and the reverse proxy](tls-and-nginx.md)) and an account for
yourself as the server's owner (see [Accounts and staff](accounts.md)).

## What you need

- A Linux machine with systemd. The defaults suit a few thousand people on
  2 cores and 2 GB of memory; see
  [what a server needs](operating.md#what-a-server-needs).
- A domain for people's addresses, such as `example.org` in
  `kim@example.org`, and a host name for the server itself, which may be
  the same or another, such as `heimdall.example.org`.
- To build it: Rust 1.91 or later, git and a C compiler.
  - Arch: `pacman -S rust git base-devel`
  - Debian or Ubuntu: `apt install cargo git build-essential pkg-config`

## Getting the source

The protocol is a git submodule, so clone with it:

```sh
git clone --recursive https://github.com/CatsAreCool710/heimdall-server.git
cd heimdall-server
```

In a clone made without `--recursive`, fetch the submodule with:

```sh
git submodule update --init
```

## The Arch Linux package

```sh
cd packaging/arch
makepkg -si
```

The package builds the server from your clone and installs:

| What | Where |
|------|-------|
| The program | `/usr/bin/heimdall-server` |
| The systemd unit | `/usr/lib/systemd/system/heimdall.service` |
| The `heimdall` user (sysusers) | `/usr/lib/sysusers.d/heimdall.conf` |
| Its folders (tmpfiles) | `/usr/lib/tmpfiles.d/heimdall.conf` |
| A config to start from | `/etc/heimdall/heimdall.toml` |
| The sample nginx site, the certbot deploy hook, the README, and the protocol's privacy and encryption documents | `/usr/share/doc/heimdall-server/` |

The package does not run the tests; the project's own checks run them on
every change.

The config it installs has the domain `example.org` and keeps the
database at `/var/lib/heimdall/heimdall.db`. Pacman treats it as a backup
file, so your changes are kept across upgrades. The packaged program reads
`/etc/heimdall/heimdall.toml` when no other config is named.

After installing, the package prints the first steps:

1. Set your domain in `/etc/heimdall/heimdall.toml`, then run
   `heimdall-server config check`.
2. Add yourself as an admin, as the server's own user:
   `sudo -u heimdall heimdall-server user add yourname --admin`
3. `sudo systemctl enable --now heimdall`
4. Put nginx in front for TLS, from
   `/usr/share/doc/heimdall-server/nginx.conf`.
5. Open UDP port 7373 for QUIC, and set up the certbot deploy hook for
   your certificate.

In step 2, use `--owner` instead of `--admin` to be the server's owner,
who also changes its settings and chooses its staff from the apps. See
[server roles](accounts.md#server-roles).

After an upgrade, while the server runs, the package says to restart it
to use the new version:

```sh
sudo systemctl restart heimdall
```

## Other systemd Linux: the install script

```sh
scripts/install.sh heimdall.example.org
```

Run it as yourself; it asks for `sudo` when it installs. The argument is
the domain people are addressed under. The script:

1. Fetches the protocol submodule if it is missing, and builds the server
   to read `/etc/heimdall/heimdall.toml` when no config is named.
2. Installs the program to `/usr/bin/heimdall-server`, and the sysusers,
   tmpfiles and systemd files under `/usr/lib`.
3. Creates the `heimdall` user and its folders.
4. Writes `/etc/heimdall/heimdall.toml` for your domain, with the database
   at `/var/lib/heimdall/heimdall.db`. If that file exists, it says
   "Keeping the existing /etc/heimdall/heimdall.toml." and leaves it.
5. Reloads systemd and prints the next steps: add an account, start the
   service, put nginx in front and open UDP port 7373.

`scripts/package-linux.sh` makes a release archive,
`dist/heimdall-server-VERSION-linux-ARCH.tar.gz`, with a `.sha256` file
beside it. The archive holds the built program, the install script and
the packaging files. Unpack it on the server and run `scripts/install.sh
DOMAIN` from inside: it installs the program in the archive instead of
building one.

## By hand

The same steps are at the top of `packaging/systemd/heimdall.service`:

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
section of `/etc/heimdall/heimdall.toml`, add yourself and start the
service:

```sh
sudo -u heimdall heimdall-server --config /etc/heimdall/heimdall.toml user add yourname --owner
sudo systemctl enable --now heimdall
```

A program built this way reads `heimdall.toml` in the current folder
unless told otherwise, so give it `--config`, or set `HEIMDALL_CONFIG`.
The unit sets `HEIMDALL_CONFIG=/etc/heimdall/heimdall.toml` for the
service. To build the program to read that file, as the package and the
install script do, set `HEIMDALL_DEFAULT_CONFIG` at build time:

```sh
HEIMDALL_DEFAULT_CONFIG=/etc/heimdall/heimdall.toml cargo build --release -p heimdall-server-bin
```

## Trying it out without installing

From a folder of your choice:

```sh
heimdall-server config init --domain heimdall.test
heimdall-server user add yourname --owner
heimdall-server
```

`config init` writes a commented `heimdall.toml` in the current folder,
and the database is made beside it. The server then speaks plain HTTP on
`127.0.0.1:7373` and QUIC on UDP port 7373. The apps connect without TLS
to `localhost`, a name ending in `.localhost` or `.test`, or a private IP
address, which is what makes a test server like this one usable.

## The `heimdall` user and where files go

The server runs as its own system user, `heimdall`, which owns only the
database and log folders. The config belongs to root, and the server's
group can read it.

| Path | Owner and mode | Holds |
|------|----------------|-------|
| `/etc/heimdall/` | root, group heimdall, 0750 | The config folder |
| `/etc/heimdall/heimdall.toml` | root, group heimdall, 0640 | The config |
| `/etc/heimdall/tls/` | root, group heimdall, 0750 | The QUIC certificate the certbot deploy hook copies, if you use it |
| `/var/lib/heimdall/` | heimdall, 0700 | The database, `heimdall.db`, and its `-wal` and `-shm` files |
| `/var/log/heimdall/` | heimdall, 0700 | Log files, if `[logging] directory` points here |

The server, and every command that opens the database for writing, refuse
to run as root, with "refusing to run as root. Run it as the server's own
user, such as `sudo -u heimdall heimdall-server ...`". A server running
as root could do far more harm if broken into, and a database file made by
root would lock the service out of it. Run the commands as the server's
user:

```sh
sudo -u heimdall heimdall-server user list
```

`HEIMDALL_ALLOW_ROOT=1` lifts this, for containers that have no other
user. `config init`, `config check` and `server status` do not open the
database for writing, and may be run as root.

## The service

The unit, `heimdall.service`, runs `heimdall-server serve` as the
`heimdall` user. Logs go to the journal:

```sh
journalctl -u heimdall -f
```

The unit is locked down: the file system is read-only apart from the
database and log folders, the service has no privileges, and it may make
only the system calls an ordinary service needs. To see what is left:

```sh
systemd-analyze security heimdall
```

Its limits are 1 GiB of memory (`MemoryMax=1G`), 512 tasks and 65,536
open files. The unit is `Type=notify` with `WatchdogSec=30`: the server
tells systemd when it is ready, and pings it while it runs. If the server
is stopped for going over its memory, crashes or hangs for 30 seconds,
systemd starts it again, waiting longer each time, from 2 seconds up to a
minute on systemd 254 and later, and never gives up. Change these with
`systemctl edit heimdall`; see [large servers](operating.md#large-servers).

Stopping or restarting the service tells connected apps the server is
restarting; they keep their sessions and reconnect by themselves.
`systemctl reload heimdall` makes the server read its log level again.
See [stopping and restarting](operating.md#stopping-and-restarting) and
[logs](operating.md#logs).

To listen on a port below 1024 without nginx, the unit's comments name
the two capability lines to add. With nginx in front, the server needs
none.

## Ports to open

| Port | Protocol | For |
|------|----------|-----|
| 443 | TCP | nginx: the WebSocket, the web pages and the discovery document |
| 443 | UDP | Only if your nginx serves HTTP/3 |
| 7373 | UDP | QUIC, which the apps try first |

The server's own TCP port, 7373 on `127.0.0.1` to start with, stays closed
to the outside: nginx reaches it on the same machine.

## Building without the web pages

The web pages and OAuth are built in unless you leave them out. For a
server with no web code at all:

```sh
cargo build --release -p heimdall-server-bin --no-default-features
```

Such a server ignores the `[web]` section. See
[Web pages and logging in through the browser](web-pages-and-oauth.md).

## The password script for the web pages

The web pages check passwords with OPAQUE in the browser, using the
protocol's Rust code compiled to WebAssembly. The built files are kept in
the repository, in `crates/heimdall-web/assets`, so building the server
needs nothing more. Only after changing `heimdall-opaque` or
`heimdall-opaque-wasm`, run `scripts/build-wasm.sh`. It adds the
`wasm32-unknown-unknown` target, installs the `wasm-bindgen-cli` version
that `heimdall-opaque-wasm` pins into the build folder if it is missing,
and writes `opaque.js` and `opaque_bg.wasm` to
`crates/heimdall-web/assets`. Commit what it writes.

## Running the tests

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database,
and talk to it as the apps do. To check that the server builds without its
web pages:

```sh
cargo clippy -p heimdall-server-bin --no-default-features
```
