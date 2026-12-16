# Installing the server

The server is one program, `hermod-server`. It is made for Linux with
systemd, and runs there as a service under its own user. It also runs on
Windows, for trying it out, but the packaging, the service and this guide
are for Linux.

However you install it, you then need nginx in front for TLS (see
[TLS and the reverse proxy](tls-and-nginx.md)) and an account for
yourself as the server's Owner (see [Accounts and staff](accounts.md)).

## What you need

- A Linux machine with systemd, of 2 cores and 2 GB of memory or more.
  Hermod hasn't been tested with many people yet; the defaults leave room
  for about 1,000. See
  [what a server needs](operating.md#what-a-server-needs).
- A domain for people's addresses, such as `example.org` in
  `kim@example.org`, and a host name for the server itself, which may be
  the same or another, such as `hermod.example.org`.
- To build it: Rust 1.95 or later, git and a C compiler.
  - Arch: `pacman -S rust git base-devel`
  - Debian or Ubuntu: `apt install cargo git build-essential pkg-config`

## Getting the source

The protocol is a git submodule, so clone with it:

```sh
git clone --recursive https://github.com/CatsAreCool710/hermod-server.git
cd hermod-server
```

In a clone made without `--recursive`, fetch the submodule with:

```sh
git submodule update --init
```

## The Arch Linux packages

The Arch packages live in their own repository,
[hermod-pkgbuilds](https://github.com/CatsAreCool710/hermod-pkgbuilds),
for x86_64 and 64-bit ARM (aarch64, such as a Raspberry Pi):

| Package | What it installs |
|---------|------------------|
| `hermod-server` | built from the source of the newest stable release |
| `hermod-server-git` | built from the newest commit on the dev branch |
| `hermod-server-bin` | the newest stable release's Linux download |
| `hermod-server-dev-bin` | the newest dev pre-release's Linux download |

They do not need a clone of this repository. To build and install one:

```sh
git clone https://github.com/CatsAreCool710/hermod-pkgbuilds.git
cd hermod-pkgbuilds/hermod-server-dev-bin
makepkg -si
```

There is no stable release yet, so for now use `hermod-server-git` or
`hermod-server-dev-bin`. The repository's README has the details,
including how to check where a download was built.

Each package installs:

| What | Where |
|------|-------|
| The program | `/usr/bin/hermod-server` |
| The systemd unit | `/usr/lib/systemd/system/hermod.service` |
| The `hermod` user (sysusers) | `/usr/lib/sysusers.d/hermod.conf` |
| Its folders (tmpfiles) | `/usr/lib/tmpfiles.d/hermod.conf` |
| A config to start from | `/etc/hermod/hermod.toml` |
| The sample nginx site, the certbot deploy hook, the README, and the protocol's privacy and encryption documents | `/usr/share/doc/hermod-server/` |

The package does not run the tests; the project's own checks run them on
every change.

The config it installs has the domain `example.org` and keeps the
database at `/var/lib/hermod/hermod.db`. Pacman treats it as a backup
file, so your changes are kept across upgrades. The packaged program reads
`/etc/hermod/hermod.toml` when no other config is named.

After installing, the package prints the first steps:

1. Set your domain in `/etc/hermod/hermod.toml`, then run
   `hermod-server config check`.
2. Add yourself as the Owner, as the server's own user:
   `sudo -u hermod hermod-server user add yourname --owner`
3. `sudo systemctl enable --now hermod`
4. Put nginx in front for TLS, from
   `/usr/share/doc/hermod-server/nginx.conf`.
5. Open UDP port 7373 for QUIC, and set up the certbot deploy hook for
   your certificate.

The Owner also changes the server's settings and chooses its staff from
the apps; use `--admin` instead for an Admin who is not the Owner. See
[server roles](accounts.md#server-roles).

After an upgrade, while the server runs, the package says to restart it
to use the new version:

```sh
sudo systemctl restart hermod
```

## Other systemd Linux: the install script

```sh
scripts/install.sh hermod.example.org
```

Run it as yourself; it asks for `sudo` when it installs. The argument is
the domain people are addressed under. The script:

1. Fetches the protocol submodule if it is missing, and builds the server
   to read `/etc/hermod/hermod.toml` when no config is named.
2. Installs the program to `/usr/bin/hermod-server`, and the sysusers,
   tmpfiles and systemd files under `/usr/lib`.
3. Creates the `hermod` user and its folders.
4. Writes `/etc/hermod/hermod.toml` for your domain, with the database
   at `/var/lib/hermod/hermod.db`. If that file exists, it says
   "Keeping the existing /etc/hermod/hermod.toml." and leaves it.
5. Reloads systemd and prints the next steps: add an account, start the
   service, put nginx in front and open UDP port 7373.

`scripts/package-linux.sh` makes a release archive,
`dist/hermod-server-VERSION-linux-ARCH.tar.gz`, with a `.sha256` file
beside it; ARCH is `x86_64` or `aarch64`. The archive holds the built
program, the install script, the packaging files and the protocol's
privacy and encryption documents. Each release on GitHub has one for
both, built by CI with a build attestation you can check:
`gh attestation verify FILE --repo CatsAreCool710/hermod-server`. Unpack it on the server and run `scripts/install.sh
DOMAIN` from inside: it installs the program in the archive instead of
building one.

## By hand

The same steps are at the top of `packaging/systemd/hermod.service`:

```sh
cargo build --release -p hermod-server-bin
sudo install -m 755 target/release/hermod-server /usr/bin/
sudo install -m 644 packaging/systemd/hermod.sysusers /usr/lib/sysusers.d/hermod.conf
sudo install -m 644 packaging/systemd/hermod.tmpfiles /usr/lib/tmpfiles.d/hermod.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo hermod-server --config /etc/hermod/hermod.toml config init --domain example.org
sudo install -m 644 packaging/systemd/hermod.service /etc/systemd/system/
```

Then set `path = "/var/lib/hermod/hermod.db"` in the `[database]`
section of `/etc/hermod/hermod.toml`, add yourself and start the
service:

```sh
sudo -u hermod hermod-server --config /etc/hermod/hermod.toml user add yourname --owner
sudo systemctl enable --now hermod
```

A program built this way reads `hermod.toml` in the current folder
unless told otherwise, so give it `--config`, or set `HERMOD_CONFIG`.
The unit sets `HERMOD_CONFIG=/etc/hermod/hermod.toml` for the
service. To build the program to read that file, as the package and the
install script do, set `HERMOD_DEFAULT_CONFIG` at build time:

```sh
HERMOD_DEFAULT_CONFIG=/etc/hermod/hermod.toml cargo build --release -p hermod-server-bin
```

## Trying it out without installing

From a folder of your choice:

```sh
hermod-server config init --domain hermod.test
hermod-server user add yourname --owner
hermod-server
```

`config init` writes a commented `hermod.toml` in the current folder,
and the database is made beside it. The server then speaks plain HTTP on
`127.0.0.1:7373` and QUIC on UDP port 7373. The apps connect without TLS
to `localhost`, a name ending in `.localhost` or `.test`, or a private IP
address, which is what makes a test server like this one usable.

## The `hermod` user and where files go

The server runs as its own system user, `hermod`, which owns only the
database and log folders. The config belongs to root, and the server's
group can read it.

| Path | Owner and mode | Holds |
|------|----------------|-------|
| `/etc/hermod/` | root, group hermod, 0750 | The config folder |
| `/etc/hermod/hermod.toml` | root, group hermod, 0640 | The config |
| `/etc/hermod/tls/` | root, group hermod, 0750 | The QUIC certificate the certbot deploy hook copies, if you use it |
| `/var/lib/hermod/` | hermod, 0700 | The database, `hermod.db`, and its `-wal` and `-shm` files |
| `/var/log/hermod/` | hermod, 0700 | Log files, if `[logging] directory` points here |

The server, and every command that opens the database for writing, refuse
to run as root, with "refusing to run as root. Run it as the server's own
user, such as `sudo -u hermod hermod-server ...`". A server running
as root could do far more harm if broken into, and a database file made by
root would lock the service out of it. Run the commands as the server's
user:

```sh
sudo -u hermod hermod-server user list
```

`HERMOD_ALLOW_ROOT=1` lifts this, for containers that have no other
user. `config init`, `config check` and `server status` do not open the
database for writing, and may be run as root.

## The service

The unit, `hermod.service`, runs `hermod-server serve` as the
`hermod` user. Logs go to the journal:

```sh
journalctl -u hermod -f
```

The unit is locked down: the file system is read-only apart from the
database and log folders, the service has no privileges, and it may make
only the system calls an ordinary service needs. To see what is left:

```sh
systemd-analyze security hermod
```

Its limits are 1 GiB of memory (`MemoryMax=1G`), 512 tasks and 65,536
open files. The unit is `Type=notify` with `WatchdogSec=30`: the server
tells systemd when it is ready, and pings it while it runs. If the server
is stopped for going over its memory, crashes or hangs for 30 seconds,
systemd starts it again, waiting longer each time, from 2 seconds up to a
minute on systemd 254 and later, and never gives up. Change these with
`systemctl edit hermod`; see [what a server needs](operating.md#what-a-server-needs).

Stopping or restarting the service tells connected apps the server is
restarting; they keep their sessions and reconnect by themselves.
`systemctl reload hermod` makes the server read its log level again.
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
cargo build --release -p hermod-server-bin --no-default-features
```

Such a server ignores the `[web]` section. See
[Web pages and logging in through the browser](web-pages-and-oauth.md).

## The password script for the web pages

The web pages check passwords with OPAQUE in the browser, using the
protocol's Rust code compiled to WebAssembly. The built files are kept in
the repository, in `crates/hermod-web/assets`, so building the server
needs nothing more. Only after changing `hermod-opaque` or
`hermod-opaque-wasm`, run `scripts/build-wasm.sh`. It adds the
`wasm32-unknown-unknown` target, installs the `wasm-bindgen-cli` version
that `hermod-opaque-wasm` pins into the build folder if it is missing,
and writes `opaque.js` and `opaque_bg.wasm` to
`crates/hermod-web/assets`. Commit what it writes.

## Running the tests

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database,
and talk to it as the apps do. To check that the server builds without its
web pages:

```sh
cargo clippy -p hermod-server-bin --no-default-features
```
