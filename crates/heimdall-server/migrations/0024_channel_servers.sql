-- The servers a channel's own server takes people from, as its operator
-- set them with `heimdall-server channel allow-server`: a channel with
-- no row takes people from any server. This server's own people are not
-- held to it. `domain` is in lower case.
CREATE TABLE channel_servers (
    room   TEXT NOT NULL,
    domain TEXT NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;
