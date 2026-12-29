-- An allow rule follows its program to a new version only when whoever signed that version is
-- who had signed the program the rule was given to, so that is recorded with the rule.
-- NULL: nobody has looked yet. Empty: the program had no signature that could be verified.
ALTER TABLE firewall_rules ADD COLUMN signer_key TEXT;
