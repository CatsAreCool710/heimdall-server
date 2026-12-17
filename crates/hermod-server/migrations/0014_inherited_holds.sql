-- Timed suspension and reversible disable have independent event
-- identities. A channel exception lifts one event in one holding.
CREATE TABLE account_freezes (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('suspended','disabled')),
    event BLOB UNIQUE NOT NULL DEFAULT(randomblob(16)) CHECK(length(event)=16),
    started INTEGER NOT NULL,
    until_at INTEGER,
    CHECK((kind='disabled')=(until_at IS NULL)),
    PRIMARY KEY(lifetime,kind)
);
CREATE INDEX freeze_expiry ON account_freezes(until_at) WHERE until_at IS NOT NULL;
CREATE TRIGGER freeze_started AFTER INSERT ON account_freezes BEGIN
    INSERT INTO channel_holds(channel,source,started,until_at)
        SELECT channel,NEW.event,NEW.started,NEW.until_at FROM channel_owners
        WHERE active AND incarnation=NEW.lifetime;
END;
CREATE TRIGGER freeze_ended AFTER DELETE ON account_freezes BEGIN
    DELETE FROM channel_holds WHERE source=OLD.event;
END;
CREATE TRIGGER inherit_freezes AFTER INSERT ON channel_owners WHEN NEW.active BEGIN
    INSERT INTO channel_holds(channel,source,started,until_at)
        SELECT NEW.channel,event,started,until_at FROM account_freezes
        WHERE lifetime=NEW.incarnation;
END;
CREATE TRIGGER leave_freezes AFTER DELETE ON channel_owners BEGIN
    DELETE FROM channel_holds WHERE channel=OLD.channel AND source IN
        (SELECT event FROM account_freezes WHERE lifetime=OLD.incarnation);
END;

-- Preserve existing restrictions before indexing the signed rosters.
INSERT INTO account_freezes(lifetime,kind,started,until_at)
    SELECT a.incarnation,'suspended',unixepoch(),u.suspended_until FROM users u
    JOIN account_lifetimes a ON u.id=a.account WHERE u.suspended_until>unixepoch();
INSERT INTO account_freezes(lifetime,kind,started)
    SELECT a.incarnation,'disabled',unixepoch() FROM users u
    JOIN account_lifetimes a ON u.id=a.account WHERE u.disabled;
