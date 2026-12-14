-- `update_channel_version`: the product version that last started with this
-- database, so the daemon can tell the first start of a newly installed build.
-- On that start a beta or nightly build moves `update_channel` to its own
-- channel when the saved one is more stable; a more stable channel the user
-- picks later is kept while the same build runs. Empty until a daemon records it.
ALTER TABLE daemon_settings ADD COLUMN update_channel_version TEXT NOT NULL DEFAULT '';
