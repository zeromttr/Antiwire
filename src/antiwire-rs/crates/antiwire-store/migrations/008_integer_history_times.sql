-- Connection history times become integers: nanoseconds since the Unix epoch, in
-- UTC. They were 30 characters of text, in each row and again in three indexes,
-- which made them most of what the database held. `seen_domains` follows, because
-- one query reads its times beside those of `connection_logs`.
--
-- Two rules hold for every row, and the queries rely on them:
--   * `last_seen` is never before `timestamp`. A stepped clock could leave it so
--     in older rows, which are corrected here.
--   * `closed_at` is NULL until the connection closes. It was an empty string.
CREATE TABLE connection_logs_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    app_id INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    src_ip TEXT NOT NULL DEFAULT '',
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_ip TEXT NOT NULL DEFAULT '',
    dst_port INTEGER NOT NULL DEFAULT 0,
    dst_domain TEXT NOT NULL DEFAULT '',
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    action_taken TEXT NOT NULL DEFAULT 'ALLOWED',
    last_seen INTEGER NOT NULL,
    country_code TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    blocklist_names TEXT NOT NULL DEFAULT '',
    conn_id INTEGER NOT NULL DEFAULT 0,
    conn_pid INTEGER NOT NULL DEFAULT 0,
    closed_at INTEGER,
    app_path TEXT NOT NULL DEFAULT ''
);

-- Row ids are never reused, including those of deleted rows.
INSERT INTO sqlite_sequence (name, seq)
    SELECT 'connection_logs_new', seq FROM sqlite_sequence WHERE name = 'connection_logs';

-- The text is always `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`. The seconds and the
-- nanoseconds are read apart, because SQLite's own times stop at milliseconds.
INSERT INTO connection_logs_new
    SELECT id, started, app_id, protocol, src_ip, src_port, dst_ip, dst_port, dst_domain,
           bytes_sent, bytes_received, action_taken, MAX(started, seen), country_code, isp,
           blocklist_names, conn_id, conn_pid, closed, app_path
    FROM (
        SELECT *,
            COALESCE(unixepoch(substr(timestamp, 1, 19)) * 1000000000
                + CAST(substr(timestamp, 21, 9) AS INTEGER), 0) AS started,
            COALESCE(unixepoch(substr(last_seen, 1, 19)) * 1000000000
                + CAST(substr(last_seen, 21, 9) AS INTEGER), 0) AS seen,
            unixepoch(substr(closed_at, 1, 19)) * 1000000000
                + CAST(substr(closed_at, 21, 9) AS INTEGER) AS closed
        FROM connection_logs
    )
    ORDER BY id;

DROP TABLE connection_logs;
ALTER TABLE connection_logs_new RENAME TO connection_logs;

CREATE INDEX idx_connection_logs_timestamp ON connection_logs(timestamp);
CREATE INDEX idx_connection_logs_last_seen ON connection_logs(last_seen);
CREATE INDEX idx_connection_logs_app_id ON connection_logs(app_id);
CREATE INDEX idx_connection_logs_dst_port ON connection_logs(dst_port);
CREATE INDEX idx_connection_logs_src_ip ON connection_logs(src_ip);
CREATE INDEX idx_connection_logs_conn_identity
    ON connection_logs(conn_id, conn_pid, timestamp);
-- The blocked rows of a time range. It replaces an index on the action of every
-- row, which could not serve the range. A query uses it only when it spells the
-- condition the same way.
CREATE INDEX idx_connection_logs_blocked ON connection_logs(last_seen, timestamp)
    WHERE LOWER(action_taken) IN ('blocked', 'block');

CREATE TABLE seen_domains_new (
    domain TEXT PRIMARY KEY NOT NULL,
    first_seen INTEGER NOT NULL
) WITHOUT ROWID;

INSERT OR IGNORE INTO seen_domains_new
    SELECT domain,
           COALESCE(unixepoch(substr(first_seen, 1, 19)) * 1000000000
               + CAST(substr(first_seen, 21, 9) AS INTEGER), 0)
    FROM seen_domains
    ORDER BY domain;

DROP TABLE seen_domains;
ALTER TABLE seen_domains_new RENAME TO seen_domains;
