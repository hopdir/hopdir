-- Hopdir coordinator schema v1 (README §5.6, ADR 0025).
-- Portable SQL: the same file runs on SQLite and PostgreSQL.
-- Identity and the device list only. No files and no file names, ever.
-- Times are Unix seconds. Secrets (tokens, codes for polling) are stored
-- as SHA-256 hex, never in clear.

CREATE TABLE accounts (
    id          TEXT PRIMARY KEY,
    email       TEXT NOT NULL UNIQUE,
    created_at  BIGINT NOT NULL
);

CREATE TABLE identities (
    account_id        TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    provider          TEXT NOT NULL,
    provider_user_id  TEXT NOT NULL,
    PRIMARY KEY (provider, provider_user_id)
);

-- Built-in local accounts (self-hosting): Argon2id PHC strings.
CREATE TABLE passwords (
    account_id  TEXT PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    hash        TEXT NOT NULL
);

CREATE TABLE devices (
    id            TEXT PRIMARY KEY,
    account_id    TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    os            TEXT NOT NULL,
    public_key    TEXT NOT NULL,
    created_at    BIGINT NOT NULL,
    last_seen_at  BIGINT,
    revoked_at    BIGINT
);
CREATE UNIQUE INDEX devices_live_name ON devices (account_id, name) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX devices_live_key ON devices (public_key) WHERE revoked_at IS NULL;

CREATE TABLE device_tokens (
    token_hash  TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    expires_at  BIGINT
);

CREATE TABLE login_requests (
    code               TEXT PRIMARY KEY,
    poll_hash          TEXT NOT NULL UNIQUE,
    device_public_key  TEXT NOT NULL,
    name               TEXT NOT NULL,
    os                 TEXT NOT NULL,
    challenge          TEXT NOT NULL,
    status             TEXT NOT NULL,
    account_id         TEXT REFERENCES accounts (id) ON DELETE CASCADE,
    expires_at         BIGINT NOT NULL
);

CREATE TABLE web_sessions (
    token_hash  TEXT PRIMARY KEY,
    account_id  TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    expires_at  BIGINT NOT NULL
);

CREATE TABLE magic_links (
    token_hash  TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    expires_at  BIGINT NOT NULL
);
