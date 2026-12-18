-- A home needs the destination even when the recipient has never
-- opened the room. No follower copy of the room, peer or public tree.
CREATE TABLE account_routes (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    destination TEXT NOT NULL,
    PRIMARY KEY(lifetime,identity,destination)
) WITHOUT ROWID;
