-- The signature each application is expected to carry: what it had when it was first seen, or
-- what the user accepted since. Its signer is `applications.signature_fingerprint`.
-- Times here are nanoseconds since the Unix epoch, in UTC.
CREATE TABLE application_signers (
    app_id INTEGER PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    -- 0 when only a catalog lists the program, which is unsigned once that catalog is gone.
    in_file INTEGER NOT NULL,
    -- 'first_seen' or 'user'.
    accepted_by TEXT NOT NULL,
    accepted_at INTEGER NOT NULL,
    -- Goes up each time another signature is accepted.
    revision INTEGER NOT NULL
);

-- Programs found to carry another signature than the one expected of their application.
CREATE TABLE application_signer_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    app_path TEXT NOT NULL,
    -- What was expected then, all empty when nothing was.
    baseline_revision INTEGER NOT NULL,
    previous_status TEXT,
    previous_signer_key TEXT,
    -- What was found. NULL: the program could not be checked.
    status TEXT,
    signer_key TEXT,
    -- The contents of a program that no signer vouches for.
    sha256 TEXT,
    -- 1 when the program is certainly not by the signer expected.
    certain INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    state TEXT NOT NULL,
    -- Goes up with each change of state, so a decision made on an older one is refused.
    revision INTEGER NOT NULL,
    -- 0 until its alert is saved.
    alerted INTEGER NOT NULL
);
CREATE INDEX idx_signer_changes_app ON application_signer_changes(app_id, id);

-- Whether a change also raises a desktop notification. An installation that exists has said
-- whether it wants those.
ALTER TABLE daemon_settings ADD COLUMN notify_signer_change INTEGER NOT NULL DEFAULT 1;
UPDATE daemon_settings SET notify_signer_change = notify_every_connection
    WHERE EXISTS (SELECT 1 FROM applications);
