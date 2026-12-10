# Changelog

All notable changes are listed here, newest first. It is written from the
commit messages by [git-cliff](https://git-cliff.org); versions follow
[Semantic Versioning](https://semver.org).

## [Unreleased]

The first version of the server:

- Accounts with closed, by-approval or open sign-ups; admin and account
  web pages with no JavaScript; login links; device tokens.
- Rooms on each device's logged-in connection: MLS commit ordering, floor
  control, and channel moderation checked by signature; the server
  refuses or puts out accounts a channel's rules ban.
- OAuth 2 for other apps, Mastodon style (oxide-auth): app registration,
  an approval page, authorization codes with PKCE, scoped tokens (`read`,
  `talk`, `admin`) that the account page lists and logs out, revocation,
  and `/api/v1/accounts/verify_credentials`.
- QUIC (quinn) as the first transport, the WebSocket as the fallback:
  messages on one stream, audio as datagrams, on its own UDP port. TLS
  1.3 with post-quantum key exchange, with a Let's Encrypt certificate
  (reloaded on renewal; certbot deploy hook included) or one the server
  makes and the discovery document pins.
- Push notifications (Web Push / UnifiedPush) for phones.
- Runs as its own system user, refuses to run as root, and ships a locked
  down systemd unit, an Arch package and an install script.
- The database schema as sqlx migrations.
