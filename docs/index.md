# Heimdall server documentation

Heimdall is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, text messages and stored history, all end-to-end
encrypted, on a server you host yourself that cannot hear or read what is
said. This is the documentation for running that server.

Heimdall is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and updates
can still break what came before. Read the "Very experimental" section of
the [server README](../README.md#very-experimental) before relying on it
for anything.

## Guides

- [Installing the server](install.md): the Arch package, other systemd
  Linux, building from source, the `heimdall` user and where files go.
- [Configuration](configuration.md): every section and key of
  `heimdall.toml`, with its default.
- [TLS, nginx and QUIC](tls-and-nginx.md): nginx in front for the
  WebSocket and web pages, QUIC on its own UDP port, Let's Encrypt and the
  deploy hook, and the server's own certificate.
- [Accounts, sign-ups and staff](accounts.md): sign-up modes, server
  invites, staff roles and reports, the `heimdall-server` account commands, passwords
  and resetting two-step verification.
- [Web pages and OAuth](web-pages-and-oauth.md): the optional web pages,
  their script policy, OAuth for other apps and the device grant.
- [Operating a server](operating.md): logs, backups and what must stay
  secret, upgrading, stored history, announcements, limits and what a
  server needs.
- [Privacy for operators](privacy-for-operators.md): what your server can
  and cannot see.
- [Troubleshooting](troubleshooting.md): common problems and what to check.

## A first server, in short

1. Install the server: [Installing the server](install.md).
2. Set your domain in `/etc/heimdall/heimdall.toml` and check it with
   `heimdall-server config check`: [Configuration](configuration.md).
3. Add yourself as an admin and start the service:

   ```sh
   sudo -u heimdall heimdall-server user add yourname --admin
   sudo systemctl enable --now heimdall
   ```

4. Put nginx in front and open UDP port 7373 for QUIC:
   [TLS, nginx and QUIC](tls-and-nginx.md).
5. Decide who may sign up: [Accounts, sign-ups and staff](accounts.md).

## Elsewhere

- The protocol repository, a git submodule at `protocol/`, holds the
  design documents: [how the encryption works](../protocol/docs/encryption.md),
  [what the server can and cannot see](../protocol/docs/privacy.md) and
  [logging in](../protocol/docs/login.md).
- The apps are in the heimdall-client repository, with their own
  documentation.
- Contributing: [CONTRIBUTING.md](../CONTRIBUTING.md).
