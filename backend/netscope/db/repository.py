"""Every query NetScope runs. Values are always passed as parameters."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable, Sequence
from dataclasses import asdict

from netscope.db.database import Database
from netscope.flows import Connection, DnsRecord
from netscope.models import Alert, Device

DAY = 86_400

# API sort names -> SQL. Only these fixed strings ever reach an ORDER BY.
CONNECTION_SORTS = {
    "bytes": "bytes_sent + bytes_received DESC",
    "packets": "packets DESC",
    "recent": "last_seen DESC",
}
DNS_SORTS = {"queries": "queries DESC", "failures": "failures DESC", "recent": "last_seen DESC"}

_SESSION_SUMMARY = """
    SELECT s.*,
        (SELECT count(*) FROM session_devices d WHERE d.session_id = s.id) AS devices,
        (SELECT count(*) FROM connections c WHERE c.session_id = s.id) AS connections,
        (SELECT count(*) FROM dns_records r WHERE r.session_id = s.id) AS dns_records,
        (SELECT count(*) FROM alerts a WHERE a.session_id = s.id) AS alerts
    FROM sessions s
"""


class Repository:
    def __init__(self, database: Database) -> None:
        self._db = database

    # -- writing a session -------------------------------------------------------

    def create_session(self, mode: str, source: str, status: str) -> int:
        with self._db.transaction() as tx:
            return tx.execute(
                "INSERT INTO sessions (mode, source, status, started_at) VALUES (?, ?, ?, ?)",
                (mode, source, status, time.time()),
            ).lastrowid

    def save_progress(
        self,
        session_id: int,
        *,
        status: str,
        error: str,
        first_packet_at: float | None,
        last_packet_at: float | None,
        packets: int,
        bytes: int,
        connections: Iterable[Connection],
        dns: Iterable[DnsRecord],
        devices: Sequence[Device],
        alerts: Iterable[Alert],
        update_inventory: bool,
    ) -> None:
        """Writes everything new since the last call in one transaction."""
        ended = None if status in ("running", "ready") else time.time()
        with self._db.transaction() as tx:
            updated = tx.execute(
                "UPDATE sessions SET status = ?, error = ?, ended_at = ?, first_packet_at = ?, "
                "last_packet_at = ?, packets = ?, bytes = ? WHERE id = ?",
                (status, error, ended, first_packet_at, last_packet_at, packets, bytes, session_id),
            ).rowcount
            if not updated:
                return  # deleted by the user in the meantime
            tx.executemany(
                "INSERT INTO connections (session_id, client_ip, server_ip, server_port, "
                "transport, service, packets, bytes_sent, bytes_received, first_seen, last_seen) "
                "VALUES (:session_id, :client_ip, :server_ip, :server_port, :transport, :service, "
                ":packets, :bytes_sent, :bytes_received, :first_seen, :last_seen) "
                "ON CONFLICT DO UPDATE SET packets = packets + excluded.packets, "
                "bytes_sent = bytes_sent + excluded.bytes_sent, "
                "bytes_received = bytes_received + excluded.bytes_received, "
                "first_seen = min(first_seen, excluded.first_seen), "
                "last_seen = max(last_seen, excluded.last_seen)",
                ({"session_id": session_id, **asdict(c)} for c in connections),
            )
            tx.executemany(
                "INSERT INTO dns_records (session_id, client_ip, name, type, queries, answers, "
                "failures, first_seen, last_seen) VALUES (:session_id, :client_ip, :name, :type, "
                ":queries, :answers, :failures, :first_seen, :last_seen) "
                "ON CONFLICT DO UPDATE SET queries = queries + excluded.queries, "
                "answers = answers + excluded.answers, failures = failures + excluded.failures, "
                "first_seen = min(first_seen, excluded.first_seen), "
                "last_seen = max(last_seen, excluded.last_seen)",
                ({"session_id": session_id, **asdict(r)} for r in dns),
            )
            tx.executemany(
                "INSERT INTO session_devices VALUES (:session_id, :mac, :ips, :vendor, :hostname, "
                ":label, :role, :bytes_sent, :bytes_received, :first_seen, :last_seen) "
                "ON CONFLICT DO UPDATE SET ips = excluded.ips, hostname = excluded.hostname, "
                "label = excluded.label, role = excluded.role, bytes_sent = excluded.bytes_sent, "
                "bytes_received = excluded.bytes_received, last_seen = excluded.last_seen",
                (
                    {"session_id": session_id, **asdict(d), "ips": json.dumps(d.ips)}
                    for d in devices
                ),
            )
            tx.executemany(
                "INSERT INTO alerts (session_id, number, kind, severity, title, summary, evidence, "
                "why, benign, next_steps, first_seen, last_seen, reviewed) VALUES (:session_id, "
                ":id, :kind, :severity, :title, :summary, :evidence, :why, :benign, :next_steps, "
                ":ts, :last_seen, :reviewed) ON CONFLICT DO UPDATE SET "
                "severity = excluded.severity, title = excluded.title, summary = excluded.summary, "
                "evidence = excluded.evidence, last_seen = excluded.last_seen, "
                "reviewed = excluded.reviewed",
                (_alert_row(session_id, a) for a in alerts),
            )
            if update_inventory:
                _save_inventory(tx, devices)

    def interrupt_unfinished(self) -> None:
        """Sessions still marked as running after a crash or power cut."""
        with self._db.transaction() as tx:
            tx.execute(
                "UPDATE sessions SET status = 'interrupted', "
                "ended_at = coalesce(ended_at, started_at) WHERE status IN ('running', 'ready')"
            )
            tx.execute(
                "UPDATE agent_runs SET status = 'cancelled', ended_at = started_at "
                "WHERE status IN ('running', 'waiting')"
            )

    # -- reading sessions --------------------------------------------------------

    def sessions(self, limit: int = 50, offset: int = 0) -> tuple[int, list[dict]]:
        total = self._db.query("SELECT count(*) AS n FROM sessions")[0]["n"]
        rows = self._db.query(
            f"{_SESSION_SUMMARY} ORDER BY s.started_at DESC, s.id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return total, rows

    def session(self, session_id: int) -> dict | None:
        rows = self._db.query(f"{_SESSION_SUMMARY} WHERE s.id = ?", (session_id,))
        return rows[0] if rows else None

    def connections(
        self, session_id: int, *, search: str = "", sort: str = "bytes", limit: int, offset: int
    ) -> tuple[int, list[dict]]:
        return self._page(
            "connections",
            session_id,
            "client_ip LIKE :like ESCAPE '\\' OR server_ip LIKE :like ESCAPE '\\' "
            "OR service LIKE :like ESCAPE '\\' OR server_port = :search",
            CONNECTION_SORTS[sort],
            search,
            limit,
            offset,
        )

    def dns_records(
        self, session_id: int, *, search: str = "", sort: str = "queries", limit: int, offset: int
    ) -> tuple[int, list[dict]]:
        return self._page(
            "dns_records",
            session_id,
            "client_ip LIKE :like ESCAPE '\\' OR name LIKE :like ESCAPE '\\'",
            DNS_SORTS[sort],
            search,
            limit,
            offset,
        )

    def _page(
        self, table: str, session_id: int, match: str, order: str, search: str, limit: int,
        offset: int,
    ) -> tuple[int, list[dict]]:  # fmt: skip
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        parameters = {
            "session": session_id, "search": search, "like": f"%{escaped}%",
            "limit": limit, "offset": offset,
        }  # fmt: skip
        where = "session_id = :session" + (f" AND ({match})" if search else "")
        total = self._db.query(f"SELECT count(*) AS n FROM {table} WHERE {where}", parameters)
        rows = self._db.query(
            f"SELECT * FROM {table} WHERE {where} ORDER BY {order}, id LIMIT :limit OFFSET :offset",
            parameters,
        )
        return total[0]["n"], rows

    def session_devices(self, session_id: int) -> list[dict]:
        rows = self._db.query(
            "SELECT * FROM session_devices WHERE session_id = ? ORDER BY first_seen, mac",
            (session_id,),
        )
        return [{**row, "ips": json.loads(row["ips"])} for row in rows]

    def alerts(self, session_id: int) -> list[dict]:
        rows = self._db.query(
            "SELECT * FROM alerts WHERE session_id = ? ORDER BY first_seen DESC, id DESC",
            (session_id,),
        )
        decoded = ("evidence", "benign", "next_steps")
        return [
            {
                **row,
                **{field: json.loads(row[field]) for field in decoded},
                "reviewed": bool(row["reviewed"]),
            }
            for row in rows
        ]

    def session_ids(self) -> list[int]:
        return [row["id"] for row in self._db.query("SELECT id FROM sessions")]

    def save_protocols(self, session_id: int, details: dict) -> None:
        with self._db.transaction() as tx:  # the session may be gone by now
            tx.execute(
                "INSERT OR REPLACE INTO protocol_details "
                "SELECT id, ?, ? FROM sessions WHERE id = ?",
                (json.dumps(details["tree"]), json.dumps(details["notes"]), session_id),
            )

    def protocols(self, session_id: int) -> dict | None:
        rows = self._db.query(
            "SELECT tree, notes FROM protocol_details WHERE session_id = ?", (session_id,)
        )
        return {key: json.loads(value) for key, value in rows[0].items()} if rows else None

    # -- changes made by the user ------------------------------------------------

    def review_alert(self, session_id: int, number: int, reviewed: bool) -> bool:
        with self._db.transaction() as tx:
            return bool(
                tx.execute(
                    "UPDATE alerts SET reviewed = ? WHERE session_id = ? AND number = ?",
                    (reviewed, session_id, number),
                ).rowcount
            )

    def delete_session(self, session_id: int) -> bool:
        with self._db.transaction() as tx:
            deleted = tx.execute("DELETE FROM sessions WHERE id = ?", (session_id,)).rowcount
        self._db.checkpoint()
        return bool(deleted)

    # -- device inventory --------------------------------------------------------

    def known_devices(self) -> dict[str, Device]:
        return {
            row["mac"]: Device(**row)
            for row in self._db.query(
                "SELECT mac, first_seen, last_seen, vendor, hostname, label FROM devices"
            )
        }

    def save_devices(self, devices: Iterable[Device]) -> None:
        with self._db.transaction() as tx:
            _save_inventory(tx, devices)

    def forget_devices(self) -> int:
        with self._db.transaction() as tx:
            count = tx.execute("DELETE FROM devices").rowcount
        self._db.checkpoint()
        return count

    # -- log of the AI agents ----------------------------------------------------

    def create_agent_run(
        self, session_id: int, agent: str, subject: str, *, model: str, cloud: bool, masked: bool
    ) -> int:
        with self._db.transaction() as tx:
            return tx.execute(
                "INSERT INTO agent_runs (session_id, agent, subject, model, cloud, masked, status, "
                "started_at) VALUES (?, ?, ?, ?, ?, ?, 'running', ?)",
                (session_id, agent, subject, model, cloud, masked, time.time()),
            ).lastrowid

    def add_agent_step(self, run_id: int, kind: str, title: str, detail: dict) -> int:
        with self._db.transaction() as tx:
            number = tx.execute(
                "SELECT coalesce(max(number), 0) + 1 FROM agent_steps WHERE run_id = ?", (run_id,)
            ).fetchone()[0]
            tx.execute(
                "INSERT INTO agent_steps (run_id, number, kind, title, detail, ts) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, number, kind, title, json.dumps(detail, ensure_ascii=False), time.time()),
            )
        return number

    def update_agent_run(
        self, run_id: int, status: str, *, answer: str = "", note: str = "", error: str = ""
    ) -> None:
        ended = None if status in ("running", "waiting") else time.time()
        with self._db.transaction() as tx:
            tx.execute(
                "UPDATE agent_runs SET status = ?, answer = ?, note = ?, error = ?, ended_at = ? "
                "WHERE id = ?",
                (status, answer, note, error, ended, run_id),
            )

    def agent_runs(self, session_id: int, *, masked_only: bool, limit: int = 20) -> list[dict]:
        rows = self._db.query(
            "SELECT * FROM agent_runs WHERE session_id = ? AND masked >= ? "
            "ORDER BY id DESC LIMIT ?",
            (session_id, masked_only, limit),
        )
        return [self._with_steps(row) for row in rows]

    def agent_run(self, run_id: int) -> dict | None:
        rows = self._db.query("SELECT * FROM agent_runs WHERE id = ?", (run_id,))
        return self._with_steps(rows[0]) if rows else None

    def _with_steps(self, run: dict) -> dict:
        steps = self._db.query(
            "SELECT number, kind, title, detail, ts FROM agent_steps WHERE run_id = ? "
            "ORDER BY number",
            (run["id"],),
        )
        return {
            **run,
            "cloud": bool(run["cloud"]),
            "masked": bool(run["masked"]),
            "steps": [{**step, "detail": json.loads(step["detail"])} for step in steps],
        }

    # -- settings and clean-up ---------------------------------------------------

    def settings(self) -> dict[str, int]:
        return {r["key"]: int(r["value"]) for r in self._db.query("SELECT * FROM settings")}

    def change_settings(self, changes: dict[str, int]) -> None:
        with self._db.transaction() as tx:
            tx.executemany(
                "UPDATE settings SET value = ? WHERE key = ?",
                [(str(value), key) for key, value in changes.items()],
            )

    def delete_old_data(self, now: float | None = None) -> int:
        """Applies the retention setting. Returns the number of deleted sessions.

        Age counts from when NetScope recorded a session, so importing an old
        PCAP does not make it vanish at once. The device inventory stays: without
        it, devices you already know would be reported as new.
        """
        days = self.settings()["retention_days"]
        if days == 0:
            return 0
        cutoff = (now or time.time()) - days * DAY
        with self._db.transaction() as tx:
            deleted = tx.execute(
                "DELETE FROM sessions WHERE status NOT IN ('running', 'ready') "
                "AND coalesce(ended_at, started_at) < ?",
                (cutoff,),
            ).rowcount
            # A capture running for weeks also has to let go of its oldest records.
            for table in ("connections", "dns_records", "alerts"):
                tx.execute(
                    f"DELETE FROM {table} WHERE last_seen < ? AND session_id IN "
                    "(SELECT id FROM sessions WHERE mode = 'live' AND status = 'running')",
                    (cutoff,),
                )
        self._db.checkpoint()
        return deleted


def _save_inventory(tx, devices: Iterable[Device]) -> None:
    tx.executemany(
        "INSERT INTO devices (mac, vendor, hostname, label, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET hostname = excluded.hostname, "
        "label = excluded.label, last_seen = max(last_seen, excluded.last_seen)",
        [(d.mac, d.vendor, d.hostname, d.label, d.first_seen, d.last_seen) for d in devices],
    )


def _alert_row(session_id: int, alert: Alert) -> dict:
    row = asdict(alert)
    for field in ("evidence", "benign", "next_steps"):
        row[field] = json.dumps(row[field], ensure_ascii=False)
    return {**row, "session_id": session_id, "severity": str(alert.severity)}
