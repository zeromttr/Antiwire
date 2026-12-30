-- What a connection came from is now kept for every program, and not only for those that ran a
-- script: the program, its script if it ran one, and the chain of parents.
ALTER TABLE script_runs RENAME TO origins;
ALTER TABLE script_run_parents RENAME TO origin_parents;
ALTER TABLE origin_parents RENAME COLUMN run_id TO origin_id;

-- NULL, all four: the program ran no script, or that could not be told.
ALTER TABLE origins ADD COLUMN script_runtime TEXT;
ALTER TABLE origins ADD COLUMN script_kind TEXT;
ALTER TABLE origins ADD COLUMN script_name TEXT;
ALTER TABLE origins ADD COLUMN script_path TEXT;
UPDATE origins
SET script_runtime = runtime, script_kind = kind, script_name = name, script_path = path;
ALTER TABLE origins DROP COLUMN runtime;
ALTER TABLE origins DROP COLUMN kind;
ALTER TABLE origins DROP COLUMN name;
ALTER TABLE origins DROP COLUMN path;

-- NULL: nothing is known of how the program was started, or the connection is of none.
ALTER TABLE connection_logs RENAME COLUMN script_run_id TO origin_id;
DROP INDEX idx_connection_logs_script_run;
CREATE INDEX idx_connection_logs_origin ON connection_logs(origin_id)
    WHERE origin_id IS NOT NULL;
