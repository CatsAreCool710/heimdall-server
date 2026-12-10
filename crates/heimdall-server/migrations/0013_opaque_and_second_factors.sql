-- Passwords move to OPAQUE (RFC 9807): the server keeps a registration
-- record it cannot learn the password from, instead of an Argon2 hash of a
-- password it was sent. A hash cannot be turned into a record, so every
-- account sets its password again: `heimdall-server user passwd NAME`.
-- Until then it cannot log in with a password (login links and saved
-- device logins still work).
ALTER TABLE users DROP COLUMN password_hash;
ALTER TABLE users ADD COLUMN opaque_record BLOB;

-- An authenticator app (TOTP, RFC 6238), if the person turned one on: its
-- secret (the server must have it to check codes), whether it is on yet
-- (it is set up, then confirmed with a code), and the last time step a
-- code was taken for, so no code works twice.
ALTER TABLE users ADD COLUMN totp_secret BLOB;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
-- The random id passkeys know the account by (a UUID), made with its
-- first passkey. Not the account's name, so a passkey says nothing more.
ALTER TABLE users ADD COLUMN webauthn_id TEXT;
CREATE UNIQUE INDEX users_by_webauthn_id ON users(webauthn_id);

-- Backup codes: each logs in once in place of an authenticator code. Only
-- hashes are kept.
CREATE TABLE backup_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash    BLOB NOT NULL,
    PRIMARY KEY (user_id, hash)
) WITHOUT ROWID;

-- Passkeys (WebAuthn credentials): public keys only, as webauthn-rs keeps
-- them (JSON), by credential id.
CREATE TABLE passkeys (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cred_id      BLOB NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    data         TEXT NOT NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    last_used_at INTEGER
);
CREATE INDEX passkeys_by_user ON passkeys(user_id);

-- Logins waiting for someone to approve them with a short code, either way
-- round: `app` is an app on a device with no handy browser, approved on the
-- web pages (OAuth device authorization, RFC 8628); `browser` is a browser
-- without JavaScript, approved from an app that is logged in. The waiting
-- side holds a long secret (only its hash is kept); the person types the
-- short code.
CREATE TABLE device_grants (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    secret_hash BLOB NOT NULL UNIQUE,
    user_code   TEXT NOT NULL UNIQUE,
    client_id   INTEGER REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scopes      TEXT NOT NULL DEFAULT '',
    -- waiting, approved or denied; who approved it.
    status      TEXT NOT NULL DEFAULT 'waiting',
    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at  INTEGER NOT NULL,
    -- When the app last asked, so one asking too often is told to slow down.
    polled_at   INTEGER NOT NULL DEFAULT 0
);
