# Notes for AI coding agents: Hermod server

Read [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first.
This file adds what an agent needs most often. Hermod is a privacy-first,
end-to-end encrypted push-to-talk system, and very experimental.

## Layout

- `crates/hermod-server`: the library: connections, rooms, the relay,
  the database (`db.rs`, sqlx with SQLite) and its migrations
  (`migrations/`, one new file per schema change, never edit a released
  one).
- `crates/hermod-web`: the optional web pages (maud, axum) and OAuth.
- `crates/hermod-server-bin`: the `hermod-server` program and its
  operator commands (clap). Build it with `-p hermod-server-bin`.
- `protocol/`: the hermod-protocol repository as a submodule, pinned to
  one commit. Change the protocol there first, then move the pin here.
- `docs/`: operator docs. `packaging/`: systemd units, nginx. The Arch
  packages are in the hermod-pkgbuilds repository.

## Commands

| What | Command |
|------|---------|
| Set up a clone | `scripts/setup-dev.sh` |
| Everything CI checks | `scripts/check.sh` |
| A local test server | `scripts/dev.sh setup`, then `scripts/dev.sh run` |
| Its test accounts and passwords | `scripts/dev.sh accounts` |

The test server lives in `dev/`, which git ignores; its passwords are
random and stay there. On Windows, stop a running test server before
building: Windows locks a running program's file.

Operator commands go in subject groups (`user`, `channel`, `room`,
`invite`, `signups`, `config`, `server`), not at the top level.

## Rules that hold for every change

- **Privacy.** The server must never be able to hear or read what people
  say, or see their lists or keys. It knows who talks to whom and when,
  like a Matrix server; content stays end-to-end encrypted (MLS for
  groups, SFrame for audio). Admins cannot snoop, by design. Never log
  conversation content, keys, passwords, tokens or login links.
- **Deniability as in other MLS apps.** Voice is deniable; text and notes
  are signed. Add nothing that proves who said what to a third party, and
  never put signatures in abuse reports.
- **Accessibility, both ways.** Everything works with a screen reader
  (native controls with labels, announcements spoken) and looks right to
  sighted people (clear layout, visible focus, visible text for anything
  spoken or played as a sound, contrast at WCAG 2.2 AA or better).
- **Libraries, not hand-rolled code.** Use well-known, maintained crates,
  above all for cryptography, formats and protocols. Write code by hand
  only where no library fits, and say why in the commit. sqlx stays on
  0.8.
- **Unreleased.** The protocol version stays 1 and there are no
  compatibility shims: change the format and the code together.
- **Names in examples and tests.** Only `example.org`, `example.net`,
  `*.example`, `hermod.test` and other reserved names, and test people
  such as Kim, Sam and Ana. Never real domains, real people, personal
  details or local paths. Do not name other push-to-talk products.
- **Never commit local data.** `dev/`, databases, `.env` files, keys and
  passwords stay out; the pre-commit hook refuses them.

## Tests and failures

- A failing test is a finding. Trace it to its real cause in the code or
  the test, and fix that. Do not rerun until it passes, loosen what it
  checks, or call it flaky without saying why it fails.
- Tests wait for the event they expect, with a deadline; they never sleep
  a fixed time and hope. Allow for a busy machine: timing that holds on an
  idle one may not hold while other builds run.
- Run one heavy build or full check at a time on a machine. Two at once
  make each other's timing tests fail.

## How to work here

- Conventional Commits (`feat(rooms): ...`, `fix: ...`, `!` for breaking).
  The hooks check formatting, secrets and commit messages before each
  commit and run the full check before each push. Never bypass them
  (`--no-verify` is not allowed); fix what they report.
- Commit locally on `dev`. Do not push, tag or open pull requests unless
  the maintainer asks.
- Run `scripts/check.sh` before saying something is done. It is what CI
  runs: formatting, clippy with warnings as errors, every test, and
  `scripts/lint-repo.sh` (gitleaks, shellcheck, actionlint).
- Say plainly what you ran and what you did not.
- Docs are for people who already use their tools: do not explain how to
  use a screen reader, a terminal or git. Describe what is on screen as
  well as the keys and what is spoken.
- AI-assisted work follows CONTRIBUTING.md, "Using AI tools".
