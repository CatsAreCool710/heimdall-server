-- What a guest's device signed to join with a guest pass, as JSON
-- (heimdall_proto::GuestAccept): kept with the membership while the
-- pass lasts, and handed to the channel's members, whose devices check
-- it before they take the guest out of the encrypted group. NULL for a
-- member who is no guest, and for a guest from before this.
ALTER TABLE channel_members ADD COLUMN guest_accept TEXT;
