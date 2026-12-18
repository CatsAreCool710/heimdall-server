-- The signed delivery and the queued evidence share one transaction.
-- Keep the opaque cancellation after erasure, through the retry horizon.
CREATE TABLE case_inbox (
    home TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    delivery BLOB NOT NULL CHECK(length(delivery)=16),
    job INTEGER UNIQUE REFERENCES federation_report_jobs(id) ON DELETE SET NULL,
    report TEXT UNIQUE REFERENCES reports(id) ON DELETE SET NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY(home,external_case),
    UNIQUE(home,delivery)
);
CREATE INDEX case_inbox_age ON case_inbox(expires);
