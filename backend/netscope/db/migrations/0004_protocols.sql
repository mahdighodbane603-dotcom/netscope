-- What TShark found in a session's packets: counts per protocol and remarks, no
-- packet contents. It stays after the packets themselves are gone.

CREATE TABLE protocol_details (
    session_id INTEGER PRIMARY KEY REFERENCES sessions (id) ON DELETE CASCADE,
    tree       TEXT NOT NULL,               -- JSON array of {depth, protocol, packets, bytes}
    notes      TEXT NOT NULL                -- JSON array of {level, protocol, message, count}
);

-- Saved packets are deleted after this many hours.
INSERT INTO settings (key, value) VALUES ('packet_hours', '24');
