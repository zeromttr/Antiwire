-- What the runtime behind a connection was running, such as a script run through node: a row
-- for each script, runtime and chain of parents that was seen. It goes with the last
-- connection that names it.
CREATE TABLE script_runs (
    id INTEGER PRIMARY KEY,
    -- SHA-256 of everything the run is told from others by.
    key BLOB NOT NULL UNIQUE,
    -- The executable the connection was made from.
    program TEXT NOT NULL,
    runtime TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    -- The signatures of the executable and of the script, as last checked. NULL: not checked,
    -- or that could not be told.
    program_status TEXT,
    program_signer_key TEXT,
    script_status TEXT,
    script_signer_key TEXT
);

-- The processes a run was started by, the nearest first.
CREATE TABLE script_run_parents (
    run_id INTEGER NOT NULL REFERENCES script_runs(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    -- The name of the script it was running itself. Empty: none.
    script TEXT NOT NULL,
    status TEXT,
    signer_key TEXT,
    PRIMARY KEY (run_id, position)
) WITHOUT ROWID;

-- NULL: the connection was made by no script, or by one that could not be told.
ALTER TABLE connection_logs ADD COLUMN script_run_id INTEGER
    REFERENCES script_runs(id) ON DELETE SET NULL;
CREATE INDEX idx_connection_logs_script_run ON connection_logs(script_run_id)
    WHERE script_run_id IS NOT NULL;
