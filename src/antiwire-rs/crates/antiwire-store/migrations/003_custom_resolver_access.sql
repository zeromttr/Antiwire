-- `doh_custom_bootstrap`: the IP addresses to dial for the host a custom upstream URL
-- names, separated by commas. The resolver cannot look up its own upstream, since the
-- system's DNS points back at it, so a host it publishes no addresses for needs these.
-- Empty unless the user enters them. Read only while `doh_provider` is `custom`.
ALTER TABLE daemon_settings ADD COLUMN doh_custom_bootstrap TEXT NOT NULL DEFAULT '';

-- `doh_custom_skip_cert_verification`: whether the certificate of a custom encrypted
-- upstream is accepted without being checked, so a resolver with a self-signed
-- certificate can be used. Anyone on the path to that resolver could then read and
-- change its answers, so it is off unless the user turns it on. Read only while
-- `doh_provider` is `custom`.
ALTER TABLE daemon_settings ADD COLUMN doh_custom_skip_cert_verification INTEGER NOT NULL DEFAULT 0;
