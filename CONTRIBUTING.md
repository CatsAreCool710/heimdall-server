# Working on Hermod server

## Setting up

Clone, then run the setup script once (on Windows, in Git Bash):

```
git clone --recursive <url>
scripts/setup-dev.sh
```

It turns on the git hooks in `.githooks`, fetches the protocol submodule and switches to `dev`.

For the lint checks, install [gitleaks](https://github.com/gitleaks/gitleaks),
[shellcheck](https://www.shellcheck.net) and
[actionlint](https://github.com/rhysd/actionlint) if you can; the hooks and
`scripts/check.sh` use them when they are there.

To make rebuilds faster (a compiler cache, a faster linker), see "Faster
rebuilds" in hermod-client's `docs/install.md`; the settings go in Cargo's
own config, not in this repository.

## A local test server

`scripts/dev.sh` keeps a test server in `dev/`, which git ignores: its
config, database and passwords never go into the repository.

```
scripts/dev.sh setup      # build, write dev/hermod.toml for hermod.test, make kim (admin), sam and ana
scripts/dev.sh run        # serve on ws://127.0.0.1:7373 (Ctrl+C stops it)
scripts/dev.sh accounts   # the test accounts and their random passwords
scripts/dev.sh add bo     # one more account; --admin for an admin
scripts/dev.sh reset --yes
```

The apps take `.test` names and `127.0.0.1` as a test server and connect
without TLS, so `kim@hermod.test` logs in straight away. The web pages
are at `http://127.0.0.1:7373/`. `hermod-server -c dev/hermod.toml`
runs any operator command against it, for example `user list`. The server is
made for Linux only, but it builds on Windows too, as a local test server
for working on the apps there; stop it before building again, since a
running program's file is locked.

## License

Contributions to `docs/` are under the Creative Commons Attribution 4.0
International license, as the documentation is. Everything else is under
the GNU Affero General Public License, version 3 or later, as the server is.
See the README.

## Branches

- `dev` is where work happens. Branch from it, and open pull requests into
  it.
- `main` only ever holds releases: `dev` is merged into it by pull request
  when it is time for one.
- On GitHub, protect both: pull requests only, CI must pass, no force
  pushes.

## Commits

Commit messages are [Conventional Commits](https://www.conventionalcommits.org):
`TYPE(SCOPE): what changed`, such as `feat(rooms): let channel admins take
the floor` or `fix: keep the talk key working after reconnecting`. Types:
`feat` `fix` `perf` `refactor` `docs` `test` `build` `ci` `chore` `style`
`revert`. A `!` after the type marks a breaking change. Dev builds' notes
list these, so the commit-msg hook and CI check them.

## Checks

Nothing broken or private should get pushed, so the same checks run in
three places:

- **Before each commit** (`.githooks/pre-commit`): nothing that looks like
  local data or a secret is staged (`dev/`, databases, keys, `.env`
  files), gitleaks finds no secret in the staged changes (when gitleaks is
  installed), and the code is formatted (`cargo fmt --all` fixes it).
- **Before each push:** `scripts/check.sh`: formatting, clippy with
  warnings as errors, every test, and `scripts/lint-repo.sh`: gitleaks
  over the whole history, shellcheck on the scripts and hooks, and
  actionlint on the workflows. A lint tool that is not installed is
  skipped with a note; CI always runs it.
- **CI** (GitHub Actions, `.github/workflows/ci.yml`): the same check on
  Linux, a build with the oldest supported Rust, `cargo deny`
  (security advisories, licenses, where crates come from), the secrets,
  scripts and workflows check, and the commit messages of each pull
  request.

`git push --no-verify` skips the hook, for emergencies only: CI still runs.

## Versions

Versions follow [Semantic Versioning](https://semver.org). The repository
has one version, in `[workspace.package]` in `Cargo.toml`, which every crate
inherits; release tags are `vX.Y.Z`. Before 1.0, a breaking change or a new
feature raises the minor version and a fix the patch version.
`rust-version` there is the oldest Rust it builds with; CI checks it.

A build names itself from git, with `hermod-build` from the protocol
repository. A dev build is `X.Y.Z-dev.N`: N, the build number, is the
number of commits, and X.Y.Z is the version in `Cargo.toml`, or the next
patch version once that one is released. Only `HERMOD_RELEASE=1` makes a
release build, named `X.Y.Z`. Every build also records its commit, that
commit's date, whether files had changes on top, and the protocol commit:
`hermod-server --version` and `hermod-server server status` show
them, and crash reports and the log line at start include them. What
clients are told and the web pages show is only the version in
`Cargo.toml`, never the build or commit.

`protocol/` is the hermod-protocol repository, pinned to one commit.
Change the protocol there first, then move the pin here
(`git -C protocol pull`, commit `protocol` as `build(protocol): ...`).
Pushing refuses a pin to a protocol commit that is not pushed yet.

## Changelog and releases

Two channels, from two branches, as Heidrun has them: `main` holds only
released versions; everything else happens on `dev`.

| Channel | Branch | How it is published |
| --- | --- | --- |
| Dev | `dev` | Every push to `dev` that passes CI publishes a pre-release, `vX.Y.Z-dev.N`, with the Linux download (the `dev-build` job in `ci.yml`) |
| Stable | `main` | A push to `main` with a version not released yet publishes a release, `vX.Y.Z`, with the Linux download and the source release (the `release` job in `ci.yml`) |

The Linux download is `scripts/package-linux.sh`'s, built by CI for x86_64
and for 64-bit ARM (aarch64) on GitHub's ARM runner, each with a build
attestation (`actions/attest-build-provenance`). The Arch packages in
[hermod-pkgbuilds](https://github.com/CatsAreCool710/hermod-pkgbuilds)
follow these releases on their own: a scheduled workflow there checks
the attestations, pins the checksums and test-installs each package.
Keep the download's layout (the program, `packaging/systemd/`,
`packaging/nginx.conf`, `packaging/certbot-deploy-hook.sh`, `README.md`
and `docs/`) or change the `-bin` packages there with it. CI builds the source
release on every push: `scripts/source-archive.sh` makes
`dist/hermod-server-VERSION-src.tar.gz`, with the protocol submodule
inside, and its SHA-256, the same bytes for the same commit. Operators
build from source, or use the Linux download or the Arch packages. The
newest three dev builds are kept, each with its own tag, so one that
breaks something can be stepped back from.

### The changelog

`CHANGELOG.md` on `dev` keeps the next version's notes under
`## [X.Y.Z] Unreleased`, grouped as Added, Changed, Removed, Fixed and
Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/):
one line for each change an operator or someone using the server would
notice, in the words the apps and the server use, with defaults stated
("off by default"). The documentation in `docs/` holds the details. Add
the line in the same commit as the change; a change nobody would notice,
such as a refactor, needs none. Put what stops working with older apps,
servers or protocol users under Breaking changes, and what someone
has to do on moving to the version (a setting to change, an order to
update in, a step before or after) under Upgrading. Both come first in
the section, and only when the version has any.

A dev build's notes list each commit since the dev build before, then
the Unreleased section under "Changes since" the latest release, then a
link to every commit since that release.

### A stable release

1. On `dev` (by the usual pull request), run
   `python scripts/release.py X.Y.Z` (`--date YYYY-MM-DD` for another day
   than today). In one commit, it sets the version in `[workspace.package]`
   in `Cargo.toml`, which every crate inherits, and in `Cargo.lock`, and
   turns `## [X.Y.Z] Unreleased` into `## [X.Y.Z] <date>`. It refuses
   uncommitted changes, a version already tagged here or on `origin`, a
   version older than the current one, and an empty Unreleased section. It
   sets the version with `cargo set-version` when cargo-edit is installed,
   or else with tomlkit (`pip install tomlkit`).
2. Merge `dev` into `main` by pull request.
3. CI on `main` sees a version with no tag and a dated changelog section,
   runs every check, builds the Linux download with `HERMOD_RELEASE=1`
   and the source release, and publishes tag `vX.Y.Z` with them and that
   section as its notes. A push to `main` whose version has no tag and no
   dated section fails, so nothing half-ready is published.
4. Bring `dev` up to `main` (`git switch dev && git merge main`), then
   start the next version's notes: `python scripts/release.py --next`
   adds `## [X.Y.Z+1] Unreleased` in a commit of its own. Push `dev`.

Once `vX.Y.Z` is tagged, dev builds are named for the next patch,
`X.Y.Z+1-dev.N`, so they never look older than the release.

## Database migrations

The schema lives in `crates/hermod-server/migrations`, as
[sqlx](https://github.com/launchbadge/sqlx) migrations built into the
program. The server applies any it has not run yet when it opens the
database, each once, in order, and refuses a database that a newer server
has migrated.

- A schema change is always a new migration. Never edit one that has
  shipped: sqlx checksums them, and a server that ran the old one refuses
  to start. The test `shipped_migrations_are_never_edited` in `db.rs`
  lists each migration's checksum; add yours there.
- Make one with sqlx-cli (`cargo install --locked sqlx-cli
  --no-default-features --features sqlite`), in `crates/hermod-server`:
  `sqlx migrate add short_description`. Write plain SQLite SQL.
- The tests start from an empty database, so they run every migration.

## Dependencies

Use well-known, maintained crates rather than writing our own, above all
for cryptography. `cargo deny check` vets new ones; Dependabot proposes
updates as pull requests into `dev` each week.

## Using AI tools

Hermod itself is written with a lot of help from AI coding tools; see the
[README](README.md#how-hermod-is-made). Contributions made with them are
welcome too, on the same terms as any other:

- Say in the pull request that you used one, and which.
- You're responsible for the change: read all of it, build it, test it, and
  be ready to explain it.
- Changes to encryption, login or what the server can see need a clear
  explanation of why they're safe, whoever or whatever wrote them.
- Coding agents: see [AGENTS.md](AGENTS.md) for the layout, commands and
  rules they most often need.

## Words in the apps and the docs

- A string that an app or the server shows or speaks names a place in the
  apps with commas between its steps: "Choose File, Settings, Voice." A
  screen reader reads " > " aloud as "greater than".
- The docs name the same place with " > ", in bold, exactly as the apps
  show it: **File > Settings > Voice**.

## Privacy and accessibility

Two rules hold for every change:

- The server must not be able to hear or read what is said, or anyone's
  lists or keys: those stay end-to-end encrypted. It must not log
  conversations. Admins cannot snoop, by design.
- The apps must work fully with a screen reader: native controls with
  labels, and announcements spoken through it.
- The apps must also be clear to sighted people: a tidy layout, visible
  focus, and visible text for anything spoken or played as a sound.
