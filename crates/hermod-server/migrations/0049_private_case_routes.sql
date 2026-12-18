-- A request contains no evidence. Keep one opaque reference for an
-- exact verified place. Ending or rebinding the place revokes it.
CREATE TABLE case_routes (
    home TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    binding BLOB NOT NULL UNIQUE CHECK(length(binding)=16),
    channel INTEGER NOT NULL,
    address TEXT NOT NULL,
    generation INTEGER NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=32),
    expires INTEGER NOT NULL,
    PRIMARY KEY(home,external_case),
    FOREIGN KEY(channel,address) REFERENCES account_places(channel,address) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX case_route_member ON case_routes(channel,address);
CREATE INDEX case_route_age ON case_routes(expires);
CREATE TRIGGER expire_place_route AFTER UPDATE OF place,identity,lifetime ON account_places
WHEN NEW.place!=OLD.place OR NEW.identity!=OLD.identity OR NEW.lifetime!=OLD.lifetime BEGIN
    DELETE FROM case_routes WHERE channel=OLD.channel AND address=OLD.address;
END;
CREATE TRIGGER expire_channel_route AFTER UPDATE OF room_id,local ON channels
WHEN NEW.room_id!=OLD.room_id OR NEW.local!=OLD.local BEGIN
    DELETE FROM case_routes WHERE channel=OLD.id;
END;
