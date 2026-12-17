-- A name-only record cannot authorize a removal for any account
-- lifetime. Migration 0017 already identified unadoptable creations.
-- Keep signed standing and the lifetime-specific final records.
DROP TABLE account_closures;
DELETE FROM room_dues WHERE CASE WHEN json_valid(due)
    THEN json_type(due,'$.closed')='object' END;
DELETE FROM hub_dues WHERE CASE WHEN json_valid(due)
    THEN json_type(due,'$.closed')='object' END;
