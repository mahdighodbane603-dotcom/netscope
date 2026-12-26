-- Traffic metadata only: there is deliberately no column for packet contents.
-- Times are Unix seconds (UTC).

CREATE TABLE sessions (
    id              INTEGER PRIMARY KEY,
    mode            TEXT NOT NULL CHECK (mode IN ('demo', 'live', 'pcap', 'discovery')),
    source          TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (
                        status IN ('running', 'ready', 'finished', 'stopped', 'error', 'interrupted')
                    ),
    error           TEXT NOT NULL DEFAULT '',
    started_at      REAL NOT NULL,          -- when NetScope recorded it
    ended_at        REAL,
    first_packet_at REAL,                   -- when the traffic happened (may be years ago in a PCAP)
    last_packet_at  REAL,
    packets         INTEGER NOT NULL DEFAULT 0,
    bytes           INTEGER NOT NULL DEFAULT 0
);

-- The inventory of real devices, kept across sessions. Demo and PCAP devices
-- never enter it.
CREATE TABLE devices (
    mac        TEXT PRIMARY KEY,
    vendor     TEXT NOT NULL DEFAULT '',
    hostname   TEXT NOT NULL DEFAULT '',
    label      TEXT NOT NULL DEFAULT '',    -- name given by the user
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL
) WITHOUT ROWID;

-- What one session saw of each device, in every mode.
CREATE TABLE session_devices (
    session_id     INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    mac            TEXT NOT NULL,
    ips            TEXT NOT NULL,           -- JSON array
    vendor         TEXT NOT NULL DEFAULT '',
    hostname       TEXT NOT NULL DEFAULT '',
    label          TEXT NOT NULL DEFAULT '',
    role           TEXT NOT NULL DEFAULT '',
    bytes_sent     INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    first_seen     REAL NOT NULL,
    last_seen      REAL NOT NULL,
    PRIMARY KEY (session_id, mac)
) WITHOUT ROWID;

-- One row per client, server and server port. Repeated connections between the
-- same pair add up instead of creating new rows.
CREATE TABLE connections (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    client_ip      TEXT NOT NULL,
    server_ip      TEXT NOT NULL,
    server_port    INTEGER NOT NULL CHECK (server_port BETWEEN 0 AND 65535),
    transport      TEXT NOT NULL,
    service        TEXT NOT NULL,
    packets        INTEGER NOT NULL,
    bytes_sent     INTEGER NOT NULL,        -- client to server
    bytes_received INTEGER NOT NULL,        -- server to client
    first_seen     REAL NOT NULL,
    last_seen      REAL NOT NULL,
    UNIQUE (session_id, client_ip, server_ip, server_port, transport)
);

-- One row per client, name and record type.
CREATE TABLE dns_records (
    id         INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    client_ip  TEXT NOT NULL,
    name       TEXT NOT NULL,
    type       TEXT NOT NULL,
    queries    INTEGER NOT NULL,
    answers    INTEGER NOT NULL,
    failures   INTEGER NOT NULL,            -- "this name does not exist"
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    UNIQUE (session_id, client_ip, name, type)
);

CREATE TABLE alerts (
    id         INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    number     INTEGER NOT NULL,            -- position within the session
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    title      TEXT NOT NULL,
    summary    TEXT NOT NULL,
    evidence   TEXT NOT NULL,               -- JSON array of {label, observed, threshold}
    why        TEXT NOT NULL,
    benign     TEXT NOT NULL,               -- JSON array
    next_steps TEXT NOT NULL,               -- JSON array
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    reviewed   INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0, 1)),
    UNIQUE (session_id, number)
);

-- The UNIQUE constraints already index lookups by session. These cover the
-- sort orders of the dashboard and the clean-up of old data.
CREATE INDEX sessions_by_start ON sessions (started_at);
CREATE INDEX connections_by_size ON connections (session_id, (bytes_sent + bytes_received) DESC);
CREATE INDEX connections_by_age ON connections (session_id, last_seen);
CREATE INDEX dns_by_queries ON dns_records (session_id, queries DESC);
CREATE INDEX dns_by_age ON dns_records (session_id, last_seen);
CREATE INDEX alerts_by_age ON alerts (session_id, last_seen);
