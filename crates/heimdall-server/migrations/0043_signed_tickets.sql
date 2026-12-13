-- Every join ticket is signed by the device that made it, and every
-- account that joins with one signs for it.

-- A channel's join ticket as its maker signed it, as JSON
-- (heimdall_proto::TicketRecord). NULL for a pairing ticket and a
-- contact ticket, which nobody joins a channel with.
ALTER TABLE join_tickets ADD COLUMN record TEXT;

-- What a member's device signed to join with a ticket, as JSON
-- (heimdall_proto::JoinAccept): for any ticket now, not only a guest
-- pass.
ALTER TABLE channel_members RENAME COLUMN guest_accept TO join_accept;
-- The ticket the member joined with, as its maker signed it, as JSON
-- (heimdall_proto::TicketRecord). The member's devices put it into the
-- changes that bring them into the encrypted group.
ALTER TABLE channel_members ADD COLUMN join_ticket TEXT;

-- From before this, some guests and some who joined with a listen-only
-- ticket signed for nothing, so no member's device takes a guest out
-- of the encrypted group or holds a Listener to listening. They are
-- put out here, and need a new invite link. A guest still holds the
-- channel's key, so its staff are told that a move to a new key is
-- due.
INSERT INTO guest_key_moves (room, due)
SELECT DISTINCT room, 1 FROM channel_members
 WHERE guest_until IS NOT NULL AND join_accept IS NULL
    ON CONFLICT (room) DO UPDATE SET due = 1;
DELETE FROM channel_members
 WHERE join_accept IS NULL AND (guest_until IS NOT NULL OR listener = 1);

-- The channels' tickets from before this carry no signature, and a
-- device takes nobody who joins with one. They are revoked.
DELETE FROM join_tickets WHERE room != 'pair' AND room NOT LIKE 'contact:%';
DELETE FROM ticket_uses WHERE ticket NOT IN (SELECT id FROM join_tickets);
