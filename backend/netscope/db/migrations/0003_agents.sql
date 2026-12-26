-- What the optional AI agents did, step by step. Deleted together with the
-- session they looked at.

CREATE TABLE agent_runs (
    id         INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    agent      TEXT NOT NULL CHECK (agent IN ('triage', 'investigation', 'report', 'chat')),
    subject    TEXT NOT NULL DEFAULT '',    -- the question, or the device's MAC address
    model      TEXT NOT NULL,
    cloud      INTEGER NOT NULL CHECK (cloud IN (0, 1)),
    masked     INTEGER NOT NULL CHECK (masked IN (0, 1)),
    status     TEXT NOT NULL CHECK (
                   status IN ('running', 'waiting', 'done', 'failed', 'cancelled')
               ),
    answer     TEXT NOT NULL DEFAULT '',    -- text; for triage a JSON array
    note       TEXT NOT NULL DEFAULT '',    -- what NetScope found when checking the answer
    error      TEXT NOT NULL DEFAULT '',
    started_at REAL NOT NULL,
    ended_at   REAL
);

CREATE TABLE agent_steps (
    run_id INTEGER NOT NULL REFERENCES agent_runs (id) ON DELETE CASCADE,
    number INTEGER NOT NULL,
    kind   TEXT NOT NULL CHECK (kind IN ('lookup', 'request', 'reply')),
    title  TEXT NOT NULL,
    detail TEXT NOT NULL,                   -- JSON object, depends on the kind
    ts     REAL NOT NULL,
    PRIMARY KEY (run_id, number)
) WITHOUT ROWID;

CREATE INDEX agent_runs_by_session ON agent_runs (session_id, id);
