# Changelog

All notable changes are listed here, newest first. It is written from the
commit messages by [git-cliff](https://git-cliff.org); versions follow
[Semantic Versioning](https://semver.org).

## [Unreleased]

The first version of the server:

- Accounts with closed, by-approval or open sign-ups; admin and account
  web pages with no JavaScript; login links; device tokens.
- The anonymous room connection with blind passes, MLS commit ordering,
  floor control, and channel moderation checked by signature.
- Public channels open on a signed-in room connection, and the server
  refuses or puts out accounts their rules ban.
- Push notifications (Web Push / UnifiedPush) for phones.
- Runs as its own system user, refuses to run as root, and ships a locked
  down systemd unit, an Arch package and an install script.
- The database schema as sqlx migrations.
