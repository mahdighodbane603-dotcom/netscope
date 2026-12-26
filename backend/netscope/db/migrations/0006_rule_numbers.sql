-- A new rule must never get the number of a deleted one: alerts and mutes refer to it,
-- so the new rule would inherit them and could stay silent.

CREATE TABLE rules_new (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('contact', 'domain', 'port', 'volume')),
    value     TEXT NOT NULL,
    device    TEXT NOT NULL DEFAULT '',     -- MAC address, or empty for all devices
    from_hour INTEGER CHECK (from_hour BETWEEN 0 AND 23),
    to_hour   INTEGER CHECK (to_hour BETWEEN 0 AND 23),
    severity  TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    enabled   INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

INSERT INTO rules_new SELECT id, name, kind, value, device, from_hour, to_hour, severity, enabled FROM rules;
DROP TABLE rules;
ALTER TABLE rules_new RENAME TO rules;

-- Continue above every number that a mute still mentions, as in 'rule:3:02:00:...'.
DELETE FROM sqlite_sequence WHERE name = 'rules';
INSERT INTO sqlite_sequence (name, seq)
SELECT 'rules', max(
    (SELECT coalesce(max(id), 0) FROM rules),
    (SELECT coalesce(max(CAST(substr(key, 6) AS INTEGER)), 0) FROM mutes WHERE key LIKE 'rule:%')
);
