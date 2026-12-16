-- The first schema. Never edit a migration once it is released: add a new
-- one with `sqlx migrate add NAME` (see CONTRIBUTING.md).
--
-- Times are Unix seconds. What is sealed, the server cannot open.
--
-- AUTOINCREMENT is on the ids that something outside the database
-- remembers: a number that was deleted is then never given out again.

-- Accounts ------------------------------------------------------------

CREATE TABLE users (
    -- Running connections know their account by this number.
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    -- The name as account names are compared (PRECIS, RFC 8265: lower
    -- case, normalized), so two spellings of one name are one account
    -- whatever the script. Made in the program.
    name_key      TEXT NOT NULL,
    -- What the name looks like: its skeleton, by the confusable
    -- characters of Unicode Technical Standard #39. A new account gets
    -- no name whose skeleton an account has. Made in the program.
    skeleton      TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    disabled      INTEGER NOT NULL DEFAULT 0,
    -- The account's role is Owner if `owner`, else Admin if `admin`,
    -- else Moderator if `moderator`.
    owner         INTEGER NOT NULL DEFAULT 0,
    admin         INTEGER NOT NULL DEFAULT 0,
    moderator     INTEGER NOT NULL DEFAULT 0,
    -- A sign-up that waits for approval, and what the person wrote.
    pending       INTEGER NOT NULL DEFAULT 0,
    signup_note   TEXT NOT NULL DEFAULT '',
    -- The OPAQUE (RFC 9807) registration record. The server cannot
    -- learn the password from it.
    opaque_record BLOB NOT NULL,
    -- Moves on whenever the account's logins must all end: its password
    -- changes, it logs out everywhere, or it is disabled. A running
    -- connection remembers the value it logged in with, and the server
    -- ends those whose account has moved on.
    auth_generation INTEGER NOT NULL DEFAULT 0,
    -- An authenticator app (TOTP, RFC 6238), if the person turned one
    -- on: its secret, whether it is confirmed with a code yet, and the
    -- last time step a code was taken for, so no code works twice.
    totp_secret    BLOB,
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    -- The random id passkeys know the account by (a UUID), made with
    -- its first passkey. Not the account's name.
    webauthn_id   TEXT,
    -- The account's published keys (JSON), set by its first device.
    identity      TEXT,
    -- The account's own signed list of its devices (JSON, kept as it
    -- came): its identity key signs it, with a version that only goes
    -- up.
    device_list   TEXT,
    device_list_version INTEGER NOT NULL DEFAULT 0,
    -- The account's profile (display name and status message), sealed
    -- with a key only its devices, contacts and fellow members hold.
    profile       BLOB,
    -- How much the account has made, to cap it: counts only, never
    -- which channels or rooms. `rooms_today` counts the rooms made on
    -- day `rooms_day` (days since 1970, UTC).
    channels_made INTEGER NOT NULL DEFAULT 0,
    rooms_day     INTEGER NOT NULL DEFAULT 0,
    rooms_today   INTEGER NOT NULL DEFAULT 0,
    -- The account's own number of invite-only channels it may have made
    -- and still have, where an Admin gave it one. NULL follows the
    -- server's number (`[channels] private_per_account`); 0 is no
    -- limit.
    private_channels_most INTEGER,
    -- What the person wants this server to keep for them (JSON).
    keep          TEXT,
    -- The newest announcement the account was given.
    last_announcement INTEGER NOT NULL DEFAULT 0,
    -- An account marked as a bot: a program such as a bridge. The
    -- account asks, saying what the bot does (`bot_about`, at
    -- `bot_asked`), and an Admin approves it (`bot` = 1) or turns it
    -- down.
    bot           INTEGER NOT NULL DEFAULT 0,
    bot_about     TEXT,
    bot_asked     INTEGER,
    -- An account whose reports this server no longer takes.
    no_reports    INTEGER NOT NULL DEFAULT 0,
    -- A suspension keeps the account from logging in until a time, and
    -- lifts by itself: that time, or 0, and what the staff said.
    suspended_until  INTEGER NOT NULL DEFAULT 0,
    suspended_reason TEXT NOT NULL DEFAULT '',
    -- An account kept out of public channels, wherever they are hosted.
    restricted    INTEGER NOT NULL DEFAULT 0,
    -- An account that is local to this server: other servers get the
    -- answer for an account that does not exist, and it reaches no
    -- other server. `local_locked` says the server's Admins set it, so
    -- the person cannot change it.
    local_only    INTEGER NOT NULL DEFAULT 0,
    local_locked  INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX users_by_name_key ON users(name_key);
CREATE UNIQUE INDEX users_by_webauthn_id ON users(webauthn_id);
-- Not unique: the program refuses a name that looks like another.
CREATE INDEX users_skeleton ON users(skeleton);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Registered apps. Public apps (no secret) must use PKCE; all do.
CREATE TABLE oauth_clients (
    id            INTEGER PRIMARY KEY,
    client_id     TEXT NOT NULL UNIQUE,
    secret_hash   BLOB,
    name          TEXT NOT NULL,
    website       TEXT NOT NULL DEFAULT '',
    -- One redirect URI per line.
    redirect_uris TEXT NOT NULL,
    scopes        TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Authorization codes waiting to be traded for a token: single use, short.
CREATE TABLE oauth_codes (
    hash       BLOB PRIMARY KEY,
    -- The grant (owner, client, scopes, redirect URI, PKCE) as JSON.
    grant_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

-- What keeps an app or a browser logged in. Only hashes are kept.
CREATE TABLE tokens (
    -- Running connections know their login by this number.
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    hash         BLOB NOT NULL UNIQUE,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    csrf         TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    -- Which registered app the token was given to, and what it may do.
    -- A first-party device token has every scope and no app.
    client_id    INTEGER REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scopes       TEXT NOT NULL DEFAULT 'read talk admin'
);
CREATE INDEX tokens_by_user ON tokens(user_id);

CREATE TABLE push_subscriptions (
    token_id   INTEGER PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
    endpoint   TEXT NOT NULL,
    p256dh     BLOB NOT NULL,
    auth       BLOB NOT NULL
);

-- Each app install: its id, the device token keeping it logged in,
-- and its certificate, signed by the account's identity key (published
-- in users.identity).
CREATE TABLE devices (
    id        TEXT PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id  INTEGER REFERENCES tokens(id) ON DELETE CASCADE,
    cert      TEXT,
    last_seen INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX devices_by_user ON devices(user_id);

-- Each account's vault, sealed with a key only its devices have.
CREATE TABLE vaults (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    data    BLOB NOT NULL
);

-- The account secret sealed with the person's recovery key.
CREATE TABLE recovery (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    data    BLOB NOT NULL
);

-- Sealed notes left for an account. Who left them is not known.
CREATE TABLE inbox (
    -- A device says that it has a note by this number.
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data       BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    -- For a note left by another server: that server's domain, so its
    -- notes can go when the operator blocks it. NULL for a note left
    -- here.
    origin     TEXT
);
CREATE INDEX inbox_by_user ON inbox(user_id);

-- Server invitations: codes that let someone sign up even when sign-ups
-- are closed or need approval. Only a hash of each code is kept, and
-- nothing records who signed up with which one.
CREATE TABLE invites (
    id         INTEGER PRIMARY KEY,
    hash       BLOB NOT NULL UNIQUE,
    -- Who made it; NULL for the server's command line.
    created_by INTEGER REFERENCES users(id) ON DELETE CASCADE,
    uses_left  INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL
);
CREATE INDEX invites_by_creator ON invites(created_by);

-- Backup codes: each logs in once in place of an authenticator code.
-- Only hashes are kept.
CREATE TABLE backup_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash    BLOB NOT NULL,
    PRIMARY KEY (user_id, hash)
) WITHOUT ROWID;

-- Passkeys (WebAuthn credentials): public keys only, as webauthn-rs
-- keeps them (JSON), by credential id.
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

-- Logins waiting for someone to approve them with a short code, either
-- way round: `app` is an app on a device with no handy browser, approved
-- on the web pages (OAuth device authorization, RFC 8628); `browser` is
-- a browser without JavaScript, approved from an app that is logged in.
-- The waiting side holds a long secret (only its hash is kept); the
-- person types the short code.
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
    expires_at  INTEGER NOT NULL,
    -- When the app last asked, so one asking too often is told to slow
    -- down.
    polled_at   INTEGER NOT NULL DEFAULT 0
);

-- The people (kind 'person', value name@domain as addresses are
-- compared) and the servers (kind 'domain') an account takes no notes
-- from.
CREATE TABLE account_blocks (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL CHECK (kind IN ('person', 'domain')),
    value   TEXT NOT NULL,
    PRIMARY KEY (user_id, kind, value)
) WITHOUT ROWID;

-- Warnings from the staff to one account that it has not been given
-- yet. A warning is deleted once one of the person's own apps has it.
-- The record of staff actions (`admin_actions`) keeps that it was sent.
CREATE TABLE warnings (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at      INTEGER NOT NULL,
    text    TEXT NOT NULL
);
CREATE INDEX warnings_by_user ON warnings(user_id, id);

-- From the server's Admins to everyone. Not end-to-end encrypted.
CREATE TABLE announcements (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    text    TEXT NOT NULL,
    expires INTEGER NOT NULL
);

-- Rooms and what they keep --------------------------------------------

-- Conversations, by a random id. Their MLS group's epoch, latest
-- GroupInfo and ratchet tree, and the commits that got there, sealed
-- with a key only their members have. Nothing says whose they are.
CREATE TABLE rooms (
    id         TEXT PRIMARY KEY,
    auth_key   BLOB NOT NULL,
    epoch      INTEGER NOT NULL,
    group_info BLOB NOT NULL,
    tree       BLOB NOT NULL,
    -- Rooms of two contacts may be closed by either; channels' may not.
    closable   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE room_commits (
    room_id    TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    epoch      INTEGER NOT NULL,
    data       BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    -- What the account whose device made the commit signed to join the
    -- channel with a ticket, as JSON (hermod_proto::JoinAccept), if
    -- it joined with one: handed on with the commit, so the members'
    -- devices can check the ticket of a device that comes into the
    -- encrypted group.
    accept     TEXT,
    PRIMARY KEY (room_id, epoch)
);

-- Push endpoints of devices that want to hear about talk in a room. A
-- watch nobody sets again for 30 days is dropped (Db::sweep), so watches
-- left behind by a lost phone do not pile up, nor push for ever.
CREATE TABLE room_watches (
    room_id      TEXT NOT NULL,
    watch        TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    p256dh       BLOB NOT NULL,
    auth         BLOB NOT NULL,
    refreshed_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, watch)
);

-- Text messages and voice messages kept for a while, sealed. One
-- sequence per room numbers both, so a device asks for what came after
-- the last it has. No item says which account sent it: each carries the
-- SHA-256 of a token only the sender's device can make, which deletes
-- it.
CREATE TABLE room_seq (
    room TEXT PRIMARY KEY,
    next INTEGER NOT NULL
);
CREATE TABLE room_items (
    room    TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    at      INTEGER NOT NULL,
    -- 0: a text message; 1: a voice message.
    kind    INTEGER NOT NULL,
    data    BLOB NOT NULL,
    -- A voice message's frames, each with a 4-byte big-endian length in
    -- front.
    frames  BLOB,
    -- The group epoch when the voice message started.
    epoch   INTEGER NOT NULL DEFAULT 0,
    millis  INTEGER NOT NULL DEFAULT 0,
    size    INTEGER NOT NULL,
    owner   BLOB,
    -- The hub's number for an item of a room another server hosts.
    hub_seq INTEGER,
    PRIMARY KEY (room, seq)
) WITHOUT ROWID;
CREATE INDEX room_items_at ON room_items(kind, at);
CREATE INDEX room_items_by_hub_seq ON room_items(room, hub_seq)
    WHERE hub_seq IS NOT NULL;

-- How much of a contact conversation's history each person wants kept;
-- the lowest holds. Kept for accounts on other servers too (numbered
-- below zero, see `remote_members`), and for a hub's own setting
-- (account 0), so `user_id` does not point at `users`. A deleted
-- account's rows go with it all the same (`users_leave_rooms`).
CREATE TABLE room_retention (
    room        TEXT NOT NULL,
    user_id     INTEGER NOT NULL,
    text_days   INTEGER NOT NULL,
    text_count  INTEGER NOT NULL,
    voice_hours INTEGER NOT NULL,
    voice_count INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
);

-- Each channel's welcome message, sealed with its group's keys of
-- `epoch`. A few copies may be kept for one epoch, from different
-- members, since the server cannot tell which one the rules pin (see
-- Db::add_welcome).
CREATE TABLE room_welcome (
    id    INTEGER PRIMARY KEY,
    room  TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    data  BLOB NOT NULL
);
CREATE INDEX room_welcome_by_room ON room_welcome(room);

-- Rooms channels moved away from: kept for a while only to say where
-- each went. `data` is the move note, sealed with the old room's keys
-- of `epoch`.
CREATE TABLE moved_rooms (
    room       TEXT PRIMARY KEY,
    new_room   TEXT NOT NULL,
    epoch      INTEGER NOT NULL,
    data       BLOB NOT NULL,
    moved_at   INTEGER NOT NULL,
    -- Whether the room keeps its channel's name from being taken (see
    -- Db::move_channel).
    holds_name INTEGER NOT NULL,
    -- The version and signature of the channel's signed state that the
    -- move went with.
    version    INTEGER NOT NULL,
    signature  BLOB NOT NULL,
    -- A room a channel moved away from while it lived on this server
    -- only stays closed to other servers' accounts, who were never in
    -- it.
    local      INTEGER NOT NULL
);
CREATE INDEX moved_rooms_by_new_room ON moved_rooms(new_room);

-- Channels ------------------------------------------------------------

-- The channels this server hosts. A public channel has a name. An
-- invite-only channel has none: its room comes from a random key, and
-- the server never learns what it is called.
CREATE TABLE channels (
    id           INTEGER PRIMARY KEY,
    name         TEXT UNIQUE COLLATE NOCASE,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    -- The channel's moderation: its admin key, the signature handing
    -- over to it, and its signed rules (moderation::ChannelState).
    state        TEXT,
    -- The channel's room. For a public channel it is a hash of the name
    -- and the server's domain, made in the program.
    room_id      TEXT NOT NULL,
    -- The channel's moves to or from a public name: how many since
    -- when, so moves cannot be used to churn through names. Counts, not
    -- who made them.
    moves_made   INTEGER NOT NULL DEFAULT 0,
    moves_since  INTEGER NOT NULL DEFAULT 0,
    -- Who made the channel, for the Owners' limit on channels per
    -- account.
    created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- When the server's staff suspended the channel, or 0: nobody opens
    -- its room until they lift that. Kept with the channel, so it stays
    -- when the channel's key changes.
    suspended_at INTEGER NOT NULL DEFAULT 0,
    -- The channel's own number of members it may have, where an Admin
    -- gave it one. NULL follows the server's number for its kind
    -- (`[channels] private_members` or `public_members`); 0 is no
    -- limit.
    members_most INTEGER,
    -- The channel lives on this server only: other servers are told
    -- nothing of it, and their accounts cannot join it. An Owner opens
    -- one to other servers from an app, which moves it to a new room.
    local        INTEGER NOT NULL DEFAULT 1,
    -- What a public channel's name looks like: its skeleton, by the
    -- confusable characters of Unicode Technical Standard #39. Two
    -- names with one skeleton can be taken for each other, so the
    -- server takes only one of them. Made in the program. NULL for an
    -- invite-only channel.
    skeleton     TEXT
);
CREATE INDEX channels_by_room ON channels(room_id);
CREATE INDEX channels_by_maker ON channels(created_by);
CREATE INDEX channels_skeleton ON channels(skeleton) WHERE skeleton IS NOT NULL;

-- Accounts that opened a channel lately: its members, for the Owners'
-- limit on members per channel and for the staff's list of channels.
-- Only the last time is kept, and only for a while (the sweep forgets
-- old ones). `user_id` is below zero for an account on another server
-- (`remote_members`), so it does not point at `users`.
CREATE TABLE channel_members (
    room        TEXT NOT NULL,
    user_id     INTEGER NOT NULL,
    last_open   INTEGER NOT NULL,
    -- When a guest's membership ends; NULL for a member whose time does
    -- not end.
    guest_until INTEGER,
    -- The member joined with a listen-only ticket, and neither the
    -- channel's rules nor its Admins have said otherwise since.
    listener    INTEGER NOT NULL DEFAULT 0,
    -- What the member's device signed to join with a ticket, as JSON
    -- (hermod_proto::JoinAccept), and the ticket as its maker signed
    -- it, as JSON (hermod_proto::TicketRecord). The member's devices
    -- put both into the changes that bring them into the encrypted
    -- group.
    join_accept TEXT,
    join_ticket TEXT,
    -- What one of the channel's Admins or Owners signed to make the
    -- member a member whose time does not end, or no Listener, as JSON
    -- (hermod_proto::due::SignedChannelAction): kept as the backing of
    -- that change.
    kept_by     TEXT,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;
CREATE INDEX channel_members_by_guest_until ON channel_members(guest_until)
    WHERE guest_until IS NOT NULL;

-- Accounts that left a channel lately, with when. A device of the
-- account that was not connected when it left signs its own leave of
-- the encrypted group later, and the server takes it from such an
-- account for as long as dues are kept (the sweep forgets older ones).
CREATE TABLE channel_leavers (
    room    TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    left_at INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;

CREATE TRIGGER users_leave_rooms AFTER DELETE ON users BEGIN
    DELETE FROM room_retention WHERE user_id = OLD.id;
    DELETE FROM channel_members WHERE user_id = OLD.id;
END;

-- Accounts the server's staff keep out of a channel.
CREATE TABLE channel_removals (
    room    TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;

-- Accounts of other servers that this server's staff keep out of a
-- channel it hosts. `address` is in the form addresses are compared in
-- (hermod_proto::account_key).
CREATE TABLE channel_removals_remote (
    room    TEXT NOT NULL,
    address TEXT NOT NULL,
    PRIMARY KEY (room, address)
) WITHOUT ROWID;

-- Public channel names nobody may make, by their comparison key
-- (hermod_proto::channel_key), with the name as an Admin typed it.
CREATE TABLE blocked_names (
    name_key TEXT PRIMARY KEY,
    name     TEXT NOT NULL
) WITHOUT ROWID;

-- The servers a channel's own server takes people from, as its operator
-- set them with `hermod-server channel allow-server`: a channel with
-- no row takes people from any server. This server's own people are not
-- held to it. `domain` is in lower case.
CREATE TABLE channel_servers (
    room   TEXT NOT NULL,
    domain TEXT NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;

-- Invite-only channels their Owners put on the server's public list.
-- The server knows such a channel's name and description, and nothing
-- else new: its key stays unknown to it.
CREATE TABLE channel_listings (
    -- The channel's room.
    room        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    -- The room a public channel of this name would have: what says two
    -- names are the same, however they are written.
    name_room   TEXT NOT NULL UNIQUE,
    description TEXT,
    -- What the name looks like, as for `channels.skeleton`.
    skeleton    TEXT NOT NULL
);
CREATE INDEX channel_listings_skeleton ON channel_listings(skeleton);

-- Requests to join a listed channel that wait for its Admins, and for a
-- day after one was dealt with, that it was.
CREATE TABLE join_requests (
    room       TEXT NOT NULL,
    -- The asker's address, as addresses are compared.
    asker      TEXT NOT NULL,
    -- The asker's address, as it is written.
    address    TEXT NOT NULL,
    at         INTEGER NOT NULL,
    -- When one of the channel's Admins dealt with it, if one did. The
    -- server is not told how.
    handled_at INTEGER,
    -- The asker's token for the request, as it is written
    -- (hermod_proto::RequestToken): shown to the channel's Admins
    -- with the request, for their devices to put into the answer.
    token      TEXT NOT NULL,
    PRIMARY KEY (room, asker)
);

-- Join tickets: what lets a new member into an invite-only channel,
-- with its key. Only the hash of a ticket is kept, never the ticket.
-- Tickets of other kinds share the table: `room` says what a ticket is
-- for. A pairing ticket's is `pair`, and a contact ticket's is
-- `contact:` and the account's id.
CREATE TABLE join_tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    room         TEXT NOT NULL,
    hash         BLOB NOT NULL,
    -- The address of the account that made it.
    maker        TEXT NOT NULL,
    label        TEXT,
    created_at   INTEGER NOT NULL,
    -- When it ends, if it ends.
    expires_at   INTEGER,
    -- How many more accounts it lets in, if it has a number.
    uses_left    INTEGER,
    used         INTEGER NOT NULL DEFAULT 0,
    last_used_at INTEGER,
    -- How many seconds a guest pass gives from joining; NULL for a
    -- ticket that is none.
    guest        INTEGER,
    -- A listen-only ticket makes whoever joins with it a Listener, who
    -- hears and reads and does not talk or write.
    listener     INTEGER NOT NULL DEFAULT 0,
    -- A channel's join ticket as its maker signed it, as JSON
    -- (hermod_proto::TicketRecord). NULL for a pairing ticket and a
    -- contact ticket, which nobody joins a channel with.
    record       TEXT
);
CREATE INDEX join_tickets_by_room ON join_tickets(room);

-- Who used a ticket that counts one use for each sender, however often
-- it is asked about: a contact ticket.
CREATE TABLE ticket_uses (
    ticket INTEGER NOT NULL,
    who    TEXT NOT NULL,
    PRIMARY KEY (ticket, who)
);

-- Changes to rooms' encrypted groups that are due, until a commit that
-- carries them out is taken: each with its number in the room and the
-- due as the protocol writes it (JSON). The next number of each room is
-- kept apart, so a number is never used twice in one room.
CREATE TABLE room_dues (
    room    TEXT NOT NULL,
    id      INTEGER NOT NULL,
    due     TEXT NOT NULL,
    made_at INTEGER NOT NULL,
    PRIMARY KEY (room, id)
) WITHOUT ROWID;

-- The parts of history bundles a member's device sealed for a device
-- that joined (`history_bundle`), for the joiner's account (`address`,
-- as account_key spells it), each set by the one who sent it. A set is
-- `complete` once all its parts are in; the first complete set of a due
-- is kept, the others dropped. Kept 7 days.
CREATE TABLE history_bundles (
    room     TEXT NOT NULL,
    due      INTEGER NOT NULL,
    address  TEXT NOT NULL,
    sender   TEXT NOT NULL,
    part     INTEGER NOT NULL,
    parts    INTEGER NOT NULL,
    data     BLOB NOT NULL,
    made_at  INTEGER NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (room, due, sender, part)
) WITHOUT ROWID;
CREATE INDEX history_bundles_by_address ON history_bundles(room, address);

-- The hand-offs of history to each device that joined a room
-- (`history_key`): the due that asks for the one waiting, if any, the
-- due the last one answered, how many were made, whether the last one's bundle was reported to open
-- nothing (`history_bundle_bad`), when it was made, and the connection
-- that carried it, not asked for the one after. A device is handed
-- history once, and once more after a bundle that opened nothing. Kept
-- 7 days from the first.
CREATE TABLE history_handoffs (
    room     TEXT NOT NULL,
    address  TEXT NOT NULL,
    device   TEXT NOT NULL,
    due      INTEGER,
    handed   INTEGER,
    count    INTEGER NOT NULL DEFAULT 0,
    bad      INTEGER NOT NULL DEFAULT 0,
    carrier  INTEGER,
    first_at INTEGER NOT NULL,
    PRIMARY KEY (room, address, device)
) WITHOUT ROWID;

CREATE TABLE room_due_ids (
    room TEXT PRIMARY KEY,
    next INTEGER NOT NULL
) WITHOUT ROWID;

-- The server's signed closures of its own accounts that its staff
-- deleted or banned, by address as servers compare addresses, as JSON
-- (hermod_proto::due::ServerAccountClosure): the account's directory
-- entry carries it. `local`: the account was local to this server, so
-- no other server is told. `sent`: the hubs this server had a live link
-- to were sent it.
CREATE TABLE account_closures (
    address TEXT PRIMARY KEY,
    closure TEXT NOT NULL,
    local INTEGER NOT NULL DEFAULT 0,
    sent INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- When each room's members were last asked for fresh keys or the
-- channel moved to new ones, and whether anything was said there since.
CREATE TABLE room_refreshes (
    room         TEXT PRIMARY KEY,
    said         INTEGER NOT NULL DEFAULT 0,
    refreshed_at INTEGER NOT NULL
) WITHOUT ROWID;

-- Reports and what the staff did --------------------------------------

-- Reports: what they are about, a category, a note, the items their
-- reporter chose, where each stands, and what came of it.
--
-- A report's contents are its note, its items and its recordings. They
-- are plain text and plain audio that the reporter copied out, never a
-- signed message. They are deleted some time after the report is
-- resolved, and at once when it is withdrawn. What stays until
-- `[reports] summary_days` is the summary: who reported whom or what,
-- the category, the dates and the outcome (`contents` = 0).
--
-- `id` is the id the reporter's app made. For a report another server
-- passed on it is an id this server made, and `origin_id` is the one
-- that server gave it, so one sent twice is kept once.
CREATE TABLE reports (
    id           TEXT PRIMARY KEY,
    -- The account that made it. NULL for one another server passed on,
    -- and once that account is deleted.
    reporter     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- The reporter's address. Empty for one passed on without it, and
    -- once the account is deleted.
    from_address TEXT NOT NULL DEFAULT '',
    -- 'person', 'channel' or 'private_channel'.
    about_kind   TEXT NOT NULL,
    about        TEXT NOT NULL,
    category     TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    -- The items as JSON, without their recordings: each voice item says
    -- how many bytes `report_audio` keeps for it.
    items        TEXT NOT NULL DEFAULT '[]',
    room         TEXT,
    channel      TEXT,
    -- The domain of the server that hosts the conversation it happened
    -- in, if that is another.
    hub          TEXT,
    at           INTEGER NOT NULL,
    -- 'open', 'resolved' or 'withdrawn'.
    state        TEXT NOT NULL DEFAULT 'open',
    -- 'acted', 'no-action' or 'false', once resolved.
    outcome      TEXT,
    resolved_at  INTEGER,
    -- The staff member's address, or 'operator' for the command line.
    resolved_by  TEXT,
    -- Whether the staff here may pass the report on to the staff of
    -- another server, whether the reporter's address may go with it,
    -- and whether the note may.
    forward           INTEGER NOT NULL DEFAULT 0,
    forward_with_name INTEGER NOT NULL DEFAULT 0,
    forward_note      INTEGER NOT NULL DEFAULT 0,
    -- The domain of the server that passed the report on to this one,
    -- the id that server gave it, and the domain this server passed it
    -- on to.
    forwarded_by TEXT,
    origin_id    TEXT,
    passed_to    TEXT,
    -- Whether the note, items and recordings are still kept.
    contents     INTEGER NOT NULL DEFAULT 1,
    -- Whether the reporter was told that the staff looked at it.
    told         INTEGER NOT NULL DEFAULT 0,
    -- 1 while this server passed the report on, its reporter took it
    -- back, and the other server is still to be told to withdraw its
    -- copy.
    withdraw_owed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX reports_by_reporter ON reports(reporter, at);
CREATE INDEX reports_by_state ON reports(state, at);
CREATE UNIQUE INDEX reports_passed_on ON reports(forwarded_by, origin_id)
    WHERE forwarded_by IS NOT NULL;

-- A reported voice message's recording: a plain Ogg Opus file that the
-- reporter's device made. `item` is its place among the report's items.
CREATE TABLE report_audio (
    report TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    item   INTEGER NOT NULL,
    audio  BLOB NOT NULL,
    UNIQUE (report, item)
);

-- What the staff did with reports, and who read one from the command
-- line. `admin` is a staff member's address, or 'operator' for the
-- command line. Kept until `[reports] audit_days`.
CREATE TABLE admin_actions (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    admin  TEXT NOT NULL,
    action TEXT NOT NULL,
    -- Whom or what it concerns: an address, a channel or a room.
    about  TEXT NOT NULL DEFAULT '',
    report TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX admin_actions_by_time ON admin_actions(at);

-- An account of another server kept out of the public channels this
-- server hosts. `address` is in the form addresses are compared in
-- (hermod_proto::account_key).
CREATE TABLE restricted_remote (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;

-- Other servers --------------------------------------------------------

-- The Ed25519 keys this server signs requests to other servers with.
-- The newest one that is neither retired, revoked nor expired signs;
-- the others stay published until they expire, so what they signed just
-- before a change still checks out.
-- Key transparency: this server's log of its accounts' key events, each
-- entry as it was made, at its place in the log from 0. Never changed or
-- cut: devices that saw a longer log warn when it goes back.
CREATE TABLE key_log (
    seq   INTEGER PRIMARY KEY,
    entry BLOB NOT NULL
);

-- The key of the VRF that makes the log's account tags, made with the
-- log. Never leaves the server: anyone with it could tell whose entries
-- are whose.
CREATE TABLE key_log_vrf (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    secret BLOB NOT NULL
);

CREATE TABLE federation_keys (
    id         TEXT PRIMARY KEY,
    -- The Ed25519 seed. Never leaves the server.
    secret     BLOB NOT NULL,
    public     BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    -- When other servers stop accepting it.
    expires_at INTEGER NOT NULL,
    -- When it stopped signing, replaced by a newer key.
    retired_at INTEGER,
    -- When the operator revoked it; then it is listed as revoked.
    revoked_at INTEGER
);

-- The servers this one has talked to.
CREATE TABLE federation_peers (
    domain       TEXT PRIMARY KEY,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    -- Its federation object as last fetched (JSON), and when.
    info         TEXT,
    fetched_at   INTEGER NOT NULL DEFAULT 0,
    -- Traffic in the hour that started at `hour` (Unix hours): requests
    -- it sent here, requests sent to it, and its requests refused for
    -- being over a limit.
    hour         INTEGER NOT NULL DEFAULT 0,
    requests_in  INTEGER NOT NULL DEFAULT 0,
    requests_out INTEGER NOT NULL DEFAULT 0,
    refused      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- Domains the operator allowed or blocked with the command line, beside
-- those in the config file.
CREATE TABLE federation_policy (
    domain TEXT PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block'))
) WITHOUT ROWID;

-- What other servers publish of the accounts looked up on them: answers
-- are reused for a few minutes, and the newest signed device list seen
-- of each account is remembered, so an older one is never handed out.
-- It does not say who looked.
CREATE TABLE federation_directory (
    -- name@domain, as addresses are compared.
    address      TEXT PRIMARY KEY,
    domain       TEXT NOT NULL,
    -- The newest answer that had an account (JSON), the identity key it
    -- carried and the version of the device list that key signed.
    entry        TEXT,
    identity_key BLOB,
    list_version INTEGER NOT NULL DEFAULT 0,
    -- Whether the last answer had an account.
    present      INTEGER NOT NULL DEFAULT 0,
    -- When the other server last answered, and when someone here last
    -- asked.
    fetched_at   INTEGER NOT NULL,
    asked_at     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX federation_directory_by_domain ON federation_directory(domain);

-- Accounts on other servers that this server's operator cut off with
-- `hermod-server federation block-account`: their notes to this
-- server's people are dropped, and they open no conversation this
-- server hosts. `address` is in the form addresses are compared in.
CREATE TABLE federation_blocked_accounts (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;

-- Accounts on other servers with a room open here, by their address:
-- each gets a number, kept below zero wherever accounts are numbered,
-- so the limits and the lists that count this server's accounts count
-- them too.
CREATE TABLE remote_members (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL UNIQUE,
    seen_at INTEGER NOT NULL
);

-- The servers whose people opened a room this server hosts, and when
-- last: what the room keeps is sent to each.
CREATE TABLE room_followers (
    room    TEXT NOT NULL,
    domain  TEXT NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;
CREATE INDEX room_followers_by_domain ON room_followers(domain);

-- What waits to be sent to another server: sealed items of rooms this
-- server hosts, deleted when that server says it has them. `gap` marks
-- a note that items were dropped, which is kept longer.
CREATE TABLE federation_outbox (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    room   TEXT NOT NULL,
    at     INTEGER NOT NULL,
    gap    INTEGER NOT NULL DEFAULT 0,
    item   BLOB NOT NULL
);
CREATE INDEX federation_outbox_by_domain ON federation_outbox(domain, id);

-- Reports other servers passed on, and their withdrawals of them, as
-- JSON, in the order they came. Each is written here before the sending
-- server is answered, so an answer means it is kept, and it is worked
-- through and deleted after the answer.
CREATE TABLE federation_report_jobs (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    origin TEXT NOT NULL,
    job    TEXT NOT NULL
);
CREATE INDEX federation_report_jobs_by_origin ON federation_report_jobs(origin);

-- The highest delivery this server has handed to each server that
-- follows rooms here. A follower takes no delivery numbered at or below
-- one it has. When a follower says it has deliveries up to a number,
-- only what was handed to it up to there arrived; what waits under such
-- a number and was never handed to it is numbered anew, not deleted.
CREATE TABLE federation_sent (
    domain TEXT PRIMARY KEY,
    sent   INTEGER NOT NULL
) WITHOUT ROWID;

-- Rooms other servers host that this server's people opened, and when
-- last. What such a room keeps here is filed under `ROOM@HUB` in
-- room_items, room_seq and room_retention.
CREATE TABLE hub_rooms (
    room      TEXT NOT NULL,
    hub       TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    PRIMARY KEY (room, hub)
) WITHOUT ROWID;
CREATE INDEX hub_rooms_by_hub ON hub_rooms(hub);

-- Dues about this server's accounts (a new device list, an account
-- closed) for a hub no link was up to when they were raised: sent when
-- one is, oldest first.
CREATE TABLE hub_dues (
    id  INTEGER PRIMARY KEY,
    hub TEXT NOT NULL,
    due TEXT NOT NULL,
    at  INTEGER NOT NULL
);
CREATE INDEX hub_dues_by_hub ON hub_dues(hub, id);

-- Times for which a hub says it dropped what it held for this server.
CREATE TABLE hub_gaps (
    room    TEXT NOT NULL,
    hub     TEXT NOT NULL,
    from_at INTEGER NOT NULL,
    to_at   INTEGER NOT NULL,
    PRIMARY KEY (room, hub, from_at)
) WITHOUT ROWID;

-- The last delivery this server has from each hub.
CREATE TABLE federation_hubs (
    domain  TEXT PRIMARY KEY,
    through INTEGER NOT NULL
) WITHOUT ROWID;
