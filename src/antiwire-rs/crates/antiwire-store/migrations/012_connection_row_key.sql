-- A connection's row was found by the tracker's session id, the PID the connection opened
-- with and its start, since session ids restarted at one on every launch. The daemon now
-- reserves the row's own id as the connection opens, so the row is found by its primary key.
DROP INDEX IF EXISTS idx_connection_logs_conn_identity;
ALTER TABLE connection_logs DROP COLUMN conn_id;
ALTER TABLE connection_logs DROP COLUMN conn_pid;
