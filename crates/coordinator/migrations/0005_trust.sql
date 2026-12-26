-- The account's signed list of devices (ADR 0107). The devices sign and check
-- it; the server only keeps it and passes it on.
CREATE TABLE trust_entries (
    account_id  TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    seq         BIGINT NOT NULL,
    body        TEXT NOT NULL,
    signer      TEXT NOT NULL,
    signature   TEXT NOT NULL,
    proof       TEXT,
    PRIMARY KEY (account_id, seq)
);

-- A device that has signed in and waits to be confirmed from another one, and
-- what the two say to each other meanwhile.
ALTER TABLE devices ADD COLUMN waiting BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE devices ADD COLUMN ask_commit TEXT;
ALTER TABLE devices ADD COLUMN ask_nonce TEXT;
ALTER TABLE devices ADD COLUMN offer_by TEXT;
ALTER TABLE devices ADD COLUMN offer_nonce TEXT;
ALTER TABLE devices ADD COLUMN offer_head TEXT;
