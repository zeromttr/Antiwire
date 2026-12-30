-- Whether a program that is certainly not by the signer expected is blocked without asking.
ALTER TABLE daemon_settings ADD COLUMN block_signer_change INTEGER NOT NULL DEFAULT 0;
-- Whether the user wants that for this application never.
ALTER TABLE applications ADD COLUMN never_block INTEGER NOT NULL DEFAULT 0;

-- A block on a program is a rule of its own kind. It belongs to the change it was made for,
-- which is kept for as long as the block is there.
ALTER TABLE firewall_rules ADD COLUMN signer_change_id INTEGER
    REFERENCES application_signer_changes(id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX idx_firewall_rules_signer_change ON firewall_rules(signer_change_id)
    WHERE signer_change_id IS NOT NULL;
CREATE UNIQUE INDEX idx_firewall_rules_blocked_program ON firewall_rules(target_value)
    WHERE target_type = 'PROGRAM_BLOCK';

-- What became of the block for a change. NULL: none is wanted. 'due': one is to be made without
-- the user. 'automatic': it was, for what was found then. 'lasting': only the user lifts it.
-- 'removed': it was lifted.
ALTER TABLE application_signer_changes ADD COLUMN block TEXT;
