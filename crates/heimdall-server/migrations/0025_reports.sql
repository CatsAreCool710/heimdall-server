-- Reports in full: what they are about, a category, a note, the items
-- their reporter chose, where each stands, and what came of it.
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
CREATE TABLE reports_new (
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
    hub          TEXT,
    at           INTEGER NOT NULL,
    -- 'open', 'resolved' or 'withdrawn'.
    state        TEXT NOT NULL DEFAULT 'open',
    -- 'acted', 'no-action' or 'false', once resolved.
    outcome      TEXT,
    resolved_at  INTEGER,
    -- The staff member's address, or 'operator' for the command line.
    resolved_by  TEXT,
    forward           INTEGER NOT NULL DEFAULT 0,
    forward_with_name INTEGER NOT NULL DEFAULT 0,
    forward_note      INTEGER NOT NULL DEFAULT 0,
    forwarded_by TEXT,
    origin_id    TEXT,
    passed_to    TEXT,
    -- Whether the note, items and recordings are still kept.
    contents     INTEGER NOT NULL DEFAULT 1,
    -- Whether the reporter was told that the staff looked at it.
    told         INTEGER NOT NULL DEFAULT 0
);

-- Reports from before this. Each was about a person, with a reason and
-- words the reporter copied. They get a new id, and no account: their
-- reporters are not told when they are resolved.
INSERT INTO reports_new (id, from_address, about_kind, about, category, note, items,
                         room, channel, hub, at, forward, forward_with_name,
                         forwarded_by, passed_to)
SELECT lower(printf('%s-%s-7%s-8%s-%s', hex(randomblob(4)), hex(randomblob(2)),
                    substr(hex(randomblob(2)), 2), substr(hex(randomblob(2)), 2),
                    hex(randomblob(6)))),
       from_address, 'person', about, 'other', reason,
       CASE WHEN quoted IS NULL THEN '[]'
            ELSE json_array(json_object('from', about, 'at', at, 'kind', 'text', 'text', quoted))
       END,
       room, channel, hub, at, forward, forward_with_name, forwarded_by, passed_to
FROM reports ORDER BY id;

DROP TABLE reports;
ALTER TABLE reports_new RENAME TO reports;

CREATE INDEX reports_by_reporter ON reports (reporter, at);
CREATE INDEX reports_by_state ON reports (state, at);
CREATE UNIQUE INDEX reports_passed_on ON reports (forwarded_by, origin_id)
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
CREATE INDEX admin_actions_by_time ON admin_actions (at);

-- An account whose reports this server no longer takes.
ALTER TABLE users ADD COLUMN no_reports INTEGER NOT NULL DEFAULT 0;
