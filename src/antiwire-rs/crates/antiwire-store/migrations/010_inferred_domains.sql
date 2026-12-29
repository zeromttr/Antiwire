-- `dst_domain_inferred`: whether `dst_domain` is only an inference, from DNS
-- answers that do not say which process asked. The name used to say so itself,
-- ending in " (inferred)", so one host was stored under two names and a filter
-- on either left out the other's rows.
ALTER TABLE connection_logs ADD COLUMN dst_domain_inferred INTEGER NOT NULL DEFAULT 0;
UPDATE connection_logs
   SET dst_domain = substr(dst_domain, 1, length(dst_domain) - length(' (inferred)')),
       dst_domain_inferred = 1
 WHERE dst_domain LIKE '% (inferred)';
