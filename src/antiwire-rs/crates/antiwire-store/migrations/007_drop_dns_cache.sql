-- The address-to-name cache only guessed names for connection history, and the
-- daemon now keeps it in memory. Its indexes go with the table.
DROP TABLE IF EXISTS dns_cache_entries;
