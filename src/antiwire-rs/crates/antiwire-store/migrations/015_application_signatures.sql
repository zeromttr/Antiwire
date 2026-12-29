-- What signature an application's programs carried, and from when to when: a row for each
-- time it was something else. Times are nanoseconds since the Unix epoch, in UTC.
CREATE TABLE application_signatures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    -- The program it was first seen on. A new version with the same signature adds no row.
    app_path TEXT NOT NULL,
    status TEXT NOT NULL,
    -- NULL when the signature vouches for nobody.
    signer_key TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX idx_application_signatures_app ON application_signatures(app_id, id);

-- Programs signed only in a catalog of Windows counted as unsigned, so whom these rules were
-- given to is looked up again.
UPDATE firewall_rules SET signer_key = NULL WHERE signer_key = '';
