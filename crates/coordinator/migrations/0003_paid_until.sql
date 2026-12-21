-- Hosted servers that charge (ADR 0083): the account's subscription is paid
-- until this time (Unix seconds); NULL means never paid (trial only).
ALTER TABLE accounts ADD COLUMN paid_until BIGINT;
