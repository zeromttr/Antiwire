-- Indexes no query uses, which every connection-log write still pays for.
-- Filters on `action_taken` and `protocol` compare `LOWER(...)` or `LIKE`, which
-- the plain column indexes cannot serve; `idx_connection_logs_action_taken_lower`
-- covers the blocked filters. Sorting a page by bytes or protocol sorts the rows
-- the time filter selects. `activity_buckets.bucket_start` is the primary key,
-- whose own index already serves every range.
DROP INDEX IF EXISTS idx_connection_logs_bytes_sent;
DROP INDEX IF EXISTS idx_connection_logs_bytes_received;
DROP INDEX IF EXISTS idx_connection_logs_protocol;
DROP INDEX IF EXISTS idx_connection_logs_action_taken;
DROP INDEX IF EXISTS idx_activity_buckets_start;
