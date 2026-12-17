-- A former staff exclusion is neither a signed ban nor an MLS removal.
-- Retain only the channel-level need for a signed admission review.
CREATE TABLE admission_reviews (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE
);
INSERT INTO admission_reviews(channel)
    SELECT id FROM channels WHERE room_id IN
        (SELECT room FROM channel_removals UNION SELECT room FROM channel_removals_remote);
-- Retire all outstanding invites for these channels. An ordinary unlock
-- cannot release this separate hold or bring any of the invites back.
UPDATE channel_controls SET revision=revision+1, invitation_generation=invitation_generation+1
    WHERE channel IN (SELECT channel FROM admission_reviews);
DELETE FROM join_requests WHERE room IN
    (SELECT room_id FROM channels JOIN admission_reviews ON id=channel);
DELETE FROM join_tickets WHERE room IN
    (SELECT room_id FROM channels JOIN admission_reviews ON id=channel);
DROP TABLE channel_removals;
DROP TABLE channel_removals_remote;
