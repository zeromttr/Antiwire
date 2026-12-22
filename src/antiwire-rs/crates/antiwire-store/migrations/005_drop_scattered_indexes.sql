-- Indexes that made a burst of new connections slow to save. New rows land all
-- over an index on an address or a name, so each row had several pages of its own
-- to write, where the indexes that remain mostly grow at one end.
-- No query filters by them: `flow_key` served a match by addresses that is gone,
-- the host filter compares `LOWER(dst_domain)`, and sorting a page by address or
-- domain sorts the rows the time filter selects.
DROP INDEX IF EXISTS idx_connection_logs_flow_key;
DROP INDEX IF EXISTS idx_connection_logs_dst_ip;
DROP INDEX IF EXISTS idx_connection_logs_dst_domain;
