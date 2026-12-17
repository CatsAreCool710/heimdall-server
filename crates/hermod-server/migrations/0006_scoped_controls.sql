-- A case has no authority over another case's suspension. Account holds
-- are independent and remain until individually released or expired.
ALTER TABLE channel_controls ADD COLUMN delisted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE channel_controls ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE channel_controls ADD COLUMN invitation_generation INTEGER NOT NULL DEFAULT 1;
CREATE TABLE channel_holds (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    token BLOB PRIMARY KEY NOT NULL DEFAULT (randomblob(16)) CHECK(length(token)=16),
    source BLOB,
    report TEXT,
    started INTEGER NOT NULL,
    until_at INTEGER,
    UNIQUE (channel, source)
);
CREATE UNIQUE INDEX staff_hold ON channel_holds(channel) WHERE source IS NULL;
INSERT INTO channel_holds(channel,report,started)
    SELECT c.id,x.suspension_case,c.suspended_at FROM channels c
    JOIN channel_controls x ON x.channel=c.id WHERE c.suspended_at!=0;

-- A hold changes the effective revision even if a second reason continues
-- the suspension. The existing channel_revision trigger covers a change
-- of suspended_at. Keep one increment per operation.
CREATE TRIGGER add_hold AFTER INSERT ON channel_holds BEGIN
    UPDATE channel_controls SET revision=revision+1
        WHERE channel=NEW.channel AND (SELECT suspended_at FROM channels WHERE id=NEW.channel)!=0;
    UPDATE channels SET suspended_at=NEW.started WHERE id=NEW.channel AND suspended_at=0;
END;
CREATE TRIGGER lift_hold AFTER DELETE ON channel_holds BEGIN
    UPDATE channel_controls SET revision=revision+1
        WHERE channel=OLD.channel AND EXISTS(SELECT 1 FROM channel_holds WHERE channel=OLD.channel);
    UPDATE channels SET suspended_at=0 WHERE id=OLD.channel
        AND NOT EXISTS(SELECT 1 FROM channel_holds WHERE channel=OLD.channel);
END;
CREATE TRIGGER changed_access AFTER UPDATE OF delisted,locked ON channel_controls
WHEN NEW.delisted!=OLD.delisted OR NEW.locked!=OLD.locked BEGIN
    UPDATE channel_controls SET revision=revision+1,
        invitation_generation=invitation_generation+(NEW.locked>OLD.locked) WHERE channel=NEW.channel;
    DELETE FROM join_requests WHERE NEW.locked>OLD.locked AND room=(SELECT room_id FROM channels WHERE id=NEW.channel);
    DELETE FROM join_tickets WHERE NEW.locked>OLD.locked AND room=(SELECT room_id FROM channels WHERE id=NEW.channel);
END;

-- Only the receipt for deleting a named public channel can block a name.
-- Purging the audit expires the authority to create a block. An existing
-- block survives and has a distinct randomly generated release reference.
CREATE TABLE public_deletions (
    action INTEGER PRIMARY KEY REFERENCES admin_actions(id) ON DELETE CASCADE,
    token BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    name TEXT NOT NULL,
    skeleton TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE name_blocks (
    name_key TEXT PRIMARY KEY REFERENCES blocked_names(name_key) ON DELETE CASCADE,
    token BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    skeleton TEXT
);
INSERT INTO name_blocks(name_key) SELECT name_key FROM blocked_names;
CREATE INDEX blocked_skeletons ON name_blocks(skeleton);
CREATE TRIGGER bind_name_block AFTER INSERT ON blocked_names BEGIN
    INSERT INTO name_blocks(name_key) VALUES(NEW.name_key);
END;

-- A new assignment supersedes any unused authority over that spelling.
CREATE INDEX unclaimed_deletions ON public_deletions(skeleton) WHERE consumed=0;
CREATE TRIGGER claimed_insert_channels AFTER INSERT ON channels
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;
CREATE TRIGGER claimed_update_channels AFTER UPDATE OF skeleton ON channels
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;
CREATE TRIGGER claimed_insert_channel_listings AFTER INSERT ON channel_listings
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;
CREATE TRIGGER claimed_update_channel_listings AFTER UPDATE OF skeleton ON channel_listings
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;
