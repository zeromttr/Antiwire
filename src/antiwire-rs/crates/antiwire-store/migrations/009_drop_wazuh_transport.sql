-- `wazuh_transport` named the one SIEM sink in use. `siem_file_enabled` and
-- `siem_syslog_enabled` replaced it, and nothing reads it.
ALTER TABLE daemon_settings DROP COLUMN wazuh_transport;
