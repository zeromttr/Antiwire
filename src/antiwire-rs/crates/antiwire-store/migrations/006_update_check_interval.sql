-- `update_check_interval_hours`: hours between the daemon's checks for a new
-- release, which the user picks from 1, 2, 4, 12 and 24.
ALTER TABLE daemon_settings ADD COLUMN update_check_interval_hours INTEGER NOT NULL DEFAULT 2;
