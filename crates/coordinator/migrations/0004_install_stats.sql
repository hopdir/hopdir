-- Counting installations (ADR 0085): a random id per installation, its
-- system and version, and the days it was seen. No IP address, account or
-- device id is stored.
CREATE TABLE installs (
    id          TEXT PRIMARY KEY,
    os          TEXT NOT NULL,
    arch        TEXT NOT NULL,
    version     TEXT NOT NULL,
    first_seen  BIGINT NOT NULL,
    last_seen   BIGINT NOT NULL
);

CREATE TABLE install_days (
    install_id  TEXT NOT NULL,
    day         BIGINT NOT NULL,
    PRIMARY KEY (install_id, day)
);
