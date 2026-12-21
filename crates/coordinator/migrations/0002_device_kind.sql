-- Phone gateways (ADR 0035): a device of the account that the server runs
-- for a phone. 'device' or 'gateway'.
ALTER TABLE devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'device';
