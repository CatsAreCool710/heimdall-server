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
- Push notifications (Web Push / UnifiedPush) for phones.
- Runs as its own system user, refuses to run as root, and ships a locked
  down systemd unit, an Arch package and an install script.
- The database schema as sqlx migrations.
