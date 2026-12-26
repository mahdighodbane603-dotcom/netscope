-- Device profiles, learned behaviour, own rules, muted alerts and TLS metadata.

ALTER TABLE devices ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1));
ALTER TABLE session_devices
    ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1));

-- The name a server was looked up or greeted by, if known.
ALTER TABLE connections ADD COLUMN server_name TEXT NOT NULL DEFAULT '';

-- Whether anything was sent after the handshake. A port scan touches many
-- services without using one. Older sessions: judged by the number of packets.
ALTER TABLE connections
    ADD COLUMN has_content INTEGER NOT NULL DEFAULT 0 CHECK (has_content IN (0, 1));
UPDATE connections SET has_content = 1 WHERE packets > 4;

ALTER TABLE alerts ADD COLUMN key TEXT NOT NULL DEFAULT '';        -- same key, same activity
ALTER TABLE alerts ADD COLUMN muted INTEGER NOT NULL DEFAULT 0 CHECK (muted IN (0, 1));
ALTER TABLE alerts ADD COLUMN verdict TEXT NOT NULL DEFAULT ''
    CHECK (verdict IN ('', 'false_alarm'));

-- Traffic per device in steps of five minutes: the timeline, and what NetScope
-- learns a device's normal behaviour from.
CREATE TABLE device_activity (
    session_id     INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    mac            TEXT NOT NULL,
    start          INTEGER NOT NULL,
    bytes_sent     INTEGER NOT NULL,
    bytes_received INTEGER NOT NULL,
    packets        INTEGER NOT NULL,
    PRIMARY KEY (session_id, mac, start)
) WITHOUT ROWID;

CREATE TABLE device_services (
    session_id INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    mac        TEXT NOT NULL,
    service    TEXT NOT NULL,
    bytes      INTEGER NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    PRIMARY KEY (session_id, mac, service)
) WITHOUT ROWID;

-- From the unencrypted greeting at the start of TLS connections.
CREATE TABLE tls_records (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    client_ip   TEXT NOT NULL,
    server_ip   TEXT NOT NULL,
    server_port INTEGER NOT NULL,
    name        TEXT NOT NULL,              -- asked for by the client
    version     INTEGER NOT NULL,           -- oldest version a server chose, 0 if not seen
    connections INTEGER NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    UNIQUE (session_id, client_ip, server_ip, server_port, name)
);

CREATE TABLE rules (
    id        INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('contact', 'domain', 'port', 'volume')),
    value     TEXT NOT NULL,
    device    TEXT NOT NULL DEFAULT '',     -- MAC address, or empty for all devices
    from_hour INTEGER CHECK (from_hour BETWEEN 0 AND 23),
    to_hour   INTEGER CHECK (to_hour BETWEEN 0 AND 23),
    severity  TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    enabled   INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE TABLE mutes (
    id         INTEGER PRIMARY KEY,
    key        TEXT NOT NULL UNIQUE,        -- alert key, or 'kind:' and the kind of alert
    title      TEXT NOT NULL,               -- of the alert it was made from
    until      REAL,                        -- no end if empty
    created_at REAL NOT NULL
);
