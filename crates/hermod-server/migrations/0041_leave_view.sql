-- Count changes to the records read by the last-member check.
-- Independent of MLS and rule revisions. A leave followed by a
-- re-admission with identical visible values still expires the view.
ALTER TABLE channel_controls ADD COLUMN member_version INTEGER NOT NULL DEFAULT 1;
CREATE TRIGGER count_place_added AFTER INSERT ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel=NEW.channel;
END;
CREATE TRIGGER count_place_lost AFTER DELETE ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel=OLD.channel;
END;
CREATE TRIGGER count_place_changed AFTER UPDATE ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel IN (OLD.channel,NEW.channel);
END;
CREATE TRIGGER count_member_added AFTER INSERT ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=NEW.room);
END;
CREATE TRIGGER count_member_lost AFTER DELETE ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=OLD.room);
END;
CREATE TRIGGER count_member_changed AFTER UPDATE OF
    user_id,room,guest_until,listener,join_accept,join_ticket,kept_by,guest_origin ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel IN (SELECT id FROM channels WHERE room_id IN (OLD.room,NEW.room));
END;
CREATE TRIGGER count_confirmation AFTER UPDATE OF confirmed ON group_admissions
WHEN NEW.confirmed!=OLD.confirmed BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=NEW.room);
END;
