"""Every query NetScope runs. Values are always passed as parameters."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import asdict

from netscope.activity import Activity, ServiceUse
from netscope.db.database import Database
from netscope.detectors import Rule
from netscope.flows import Connection, DnsRecord, TlsRecord
from netscope.models import Alert, Device
from netscope.netutil import is_group_address, is_local

DAY = 86_400

# API sort names -> SQL. Only these fixed strings ever reach an ORDER BY.
CONNECTION_SORTS = {
    "bytes": "bytes_sent + bytes_received DESC",
    "packets": "packets DESC",
    "recent": "last_seen DESC",
}
DNS_SORTS = {"queries": "queries DESC", "failures": "failures DESC", "recent": "last_seen DESC"}
TLS_SORTS = {
    "connections": "connections DESC",
    "oldest": "iif(version = 0, 1, 0), version, connections DESC",
    "recent": "last_seen DESC",
}
# What can be exported in full, one row after the other.
EXPORTS = ("connections", "dns_records", "tls_records")
# Rows per session and table. Without an end, a flood of forged addresses would
# fill the disk. Beyond it, known rows keep counting and new ones are left out.
MOST_ROWS = 200_000
DEMO_MUTE = "demo/"  # so that muting something in the demo never hides a real alert

_SESSION_SUMMARY = """
    SELECT s.*,
        (SELECT count(*) FROM session_devices d WHERE d.session_id = s.id) AS devices,
        (SELECT count(*) FROM connections c WHERE c.session_id = s.id) AS connections,
        (SELECT count(*) FROM dns_records r WHERE r.session_id = s.id) AS dns_records,
        (SELECT count(*) FROM alerts a WHERE a.session_id = s.id) AS alerts
    FROM sessions s
"""


class Repository:
    def __init__(self, database: Database, most_rows: int = MOST_ROWS) -> None:
        self._db = database
        self.most_rows = most_rows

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
        tls: Iterable[TlsRecord] = (),
        activity: Iterable[Activity] = (),
        services: Iterable[ServiceUse] = (),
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
            full = {
                table: tx.execute(
                    f"SELECT count(*) FROM {table} WHERE session_id = ?", (session_id,)
                ).fetchone()[0]
                >= self.most_rows
                for table in ("connections", "dns_records")
            }
            # In the order of the index, so SQLite touches each page only once.
            connections = sorted(connections, key=lambda c: (c.client_ip, c.server_ip))
            if full["connections"]:
                connections = _only_known(
                    tx, connections, "connections WHERE session_id = ? AND client_ip = ? "
                    "AND server_ip = ? AND server_port = ? AND transport = ?",
                    lambda c: (session_id, c.client_ip, c.server_ip, c.server_port, c.transport),
                )  # fmt: skip
            dns = sorted(dns, key=lambda r: (r.client_ip, r.name))
            if full["dns_records"]:
                dns = _only_known(
                    tx, dns, "dns_records WHERE session_id = ? AND client_ip = ? "
                    "AND name = ? AND type = ?",
                    lambda r: (session_id, r.client_ip, r.name, r.type),
                )  # fmt: skip
            tx.executemany(
                "INSERT INTO connections (session_id, client_ip, server_ip, server_port, "
                "transport, service, packets, bytes_sent, bytes_received, first_seen, last_seen, "
                "server_name, has_content) "
                "VALUES (:session_id, :client_ip, :server_ip, :server_port, :transport, :service, "
                ":packets, :bytes_sent, :bytes_received, :first_seen, :last_seen, :server_name, "
                ":has_content) "
                "ON CONFLICT DO UPDATE SET packets = packets + excluded.packets, "
                "server_name = iif(excluded.server_name = '', server_name, excluded.server_name), "
                "has_content = max(has_content, excluded.has_content), "
                # Known from the name in the greeting, which later packets do not repeat.
                "service = iif(service = 'DNS over HTTPS', service, excluded.service), "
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
                "INSERT INTO session_devices (session_id, mac, ips, vendor, hostname, label, role, "
                "trusted, bytes_sent, bytes_received, first_seen, last_seen) VALUES (:session_id, "
                ":mac, :ips, :vendor, :hostname, :label, :role, :trusted, :bytes_sent, "
                ":bytes_received, :first_seen, :last_seen) "
                "ON CONFLICT DO UPDATE SET ips = excluded.ips, hostname = excluded.hostname, "
                "label = excluded.label, trusted = excluded.trusted, "
                "role = excluded.role, bytes_sent = excluded.bytes_sent, "
                "bytes_received = excluded.bytes_received, last_seen = excluded.last_seen",
                (
                    {"session_id": session_id, **asdict(d), "ips": json.dumps(d.ips)}
                    for d in devices
                ),
            )
            tx.executemany(
                "INSERT INTO alerts (session_id, number, kind, severity, title, summary, evidence, "
                "why, benign, next_steps, first_seen, last_seen, reviewed, key, muted, verdict) "
                "VALUES (:session_id, "
                ":id, :kind, :severity, :title, :summary, :evidence, :why, :benign, :next_steps, "
                ":ts, :last_seen, :reviewed, :key, :muted, :verdict) ON CONFLICT DO UPDATE SET "
                "severity = excluded.severity, title = excluded.title, summary = excluded.summary, "
                "evidence = excluded.evidence, last_seen = excluded.last_seen, "
                "reviewed = excluded.reviewed, muted = excluded.muted, "
                "verdict = excluded.verdict",
                (_alert_row(session_id, a) for a in alerts),
            )
            tx.executemany(
                "INSERT INTO tls_records (session_id, client_ip, server_ip, server_port, name, "
                "version, connections, first_seen, last_seen) VALUES (:session_id, :client_ip, "
                ":server_ip, :server_port, :name, :version, :connections, :first_seen, :last_seen) "
                "ON CONFLICT DO UPDATE SET connections = connections + excluded.connections, "
                "version = CASE WHEN version = 0 OR excluded.version = 0 "
                "THEN max(version, excluded.version) ELSE min(version, excluded.version) END, "
                "last_seen = max(last_seen, excluded.last_seen)",
                ({"session_id": session_id, **asdict(r)} for r in tls),
            )
            tx.executemany(
                "INSERT INTO device_activity VALUES (:session_id, :mac, :start, :bytes_sent, "
                ":bytes_received, :packets) ON CONFLICT DO UPDATE SET "
                "bytes_sent = bytes_sent + excluded.bytes_sent, "
                "bytes_received = bytes_received + excluded.bytes_received, "
                "packets = packets + excluded.packets",
                ({"session_id": session_id, **asdict(a)} for a in activity),
            )
            tx.executemany(
                "INSERT INTO device_services VALUES (:session_id, :mac, :service, :bytes, "
                ":first_seen, :last_seen) ON CONFLICT DO UPDATE SET "
                "bytes = bytes + excluded.bytes, last_seen = max(last_seen, excluded.last_seen)",
                ({"session_id": session_id, **asdict(s)} for s in services),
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
            "OR service LIKE :like ESCAPE '\\' OR server_name LIKE :like ESCAPE '\\' "
            "OR server_port = :search",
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

    def tls_records(
        self, session_id: int, *, search: str = "", sort: str = "connections", limit: int,
        offset: int,
    ) -> tuple[int, list[dict]]:  # fmt: skip
        return self._page(
            "tls_records",
            session_id,
            "client_ip LIKE :like ESCAPE '\\' OR server_ip LIKE :like ESCAPE '\\' "
            "OR name LIKE :like ESCAPE '\\'",
            TLS_SORTS[sort],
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
        return [_device_row(row) for row in rows]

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
                "muted": bool(row["muted"]),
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

    # -- summaries of one session ------------------------------------------------

    def services(self, session_id: int, *, in_use: bool = False) -> dict[str, int]:
        """Traffic per service, largest first. `in_use` leaves out mere knocking on ports."""
        rows = self._db.query(
            "SELECT service, sum(bytes_sent + bytes_received) AS bytes FROM connections "
            "WHERE session_id = ? AND has_content >= ? GROUP BY service ORDER BY bytes DESC",
            (session_id, in_use),
        )
        return {row["service"]: row["bytes"] for row in rows}

    def dns_totals(self, session_id: int) -> dict[str, int]:
        return self._db.query(
            "SELECT coalesce(sum(queries), 0) AS queries, coalesce(sum(failures), 0) AS failures, "
            "count(DISTINCT client_ip) AS clients FROM dns_records WHERE session_id = ?",
            (session_id,),
        )[0]

    def tls_versions(self, session_id: int) -> dict[int, int]:
        rows = self._db.query(
            "SELECT version, sum(connections) AS n FROM tls_records WHERE session_id = ? "
            "GROUP BY version",
            (session_id,),
        )
        return {row["version"]: row["n"] for row in rows}

    def unnamed_tls(self, session_id: int) -> int:
        return self._db.query(
            "SELECT coalesce(sum(connections), 0) AS n FROM tls_records "
            "WHERE session_id = ? AND name = ''",
            (session_id,),
        )[0]["n"]

    def connections_by_service(self, session_id: int, services: Sequence[str]) -> list[dict]:
        marks = ", ".join("?" * len(services))
        return self._db.query(
            "SELECT client_ip, server_ip, max(server_name) AS server_name, service, "
            "sum(bytes_sent + bytes_received) AS bytes FROM connections "
            f"WHERE session_id = ? AND service IN ({marks}) "
            "GROUP BY client_ip, server_ip, service ORDER BY bytes DESC LIMIT 100",
            (session_id, *services),
        )

    def remote_hosts(self, session_id: int) -> dict[str, dict]:
        """Internet addresses with their traffic, seen from the local side, largest first."""
        hosts: dict[str, dict] = {}
        for row in self._db.query(
            "SELECT client_ip, server_ip, max(server_name) AS name, "
            "group_concat(DISTINCT service) AS services, sum(bytes_sent) AS sent, "
            "sum(bytes_received) AS received FROM connections WHERE session_id = ? "
            "GROUP BY client_ip, server_ip",
            (session_id,),
        ):
            outgoing = not is_local(row["server_ip"])
            ip = row["server_ip"] if outgoing else row["client_ip"]
            if is_local(ip) or is_group_address(ip):
                continue
            host = hosts.setdefault(
                ip, {"ip": ip, "name": "", "services": "", "bytes_sent": 0, "bytes_received": 0}
            )
            host["name"] = host["name"] or (row["name"] if outgoing else "")
            host["services"] = host["services"] or row["services"]
            host["bytes_sent"] += row["sent"] if outgoing else row["received"]
            host["bytes_received"] += row["received"] if outgoing else row["sent"]
        ordered = sorted(hosts.values(), key=lambda h: -(h["bytes_sent"] + h["bytes_received"]))
        return {host["ip"]: host for host in ordered}

    def names(self, session_id: int) -> dict[str, dict]:
        """Names looked up or greeted, most used first."""
        rows = self._db.query(
            "SELECT name, sum(n) AS count FROM ("
            "SELECT name, queries AS n FROM dns_records WHERE session_id = :id UNION ALL "
            "SELECT name, connections FROM tls_records WHERE session_id = :id AND name <> '') "
            "GROUP BY name ORDER BY count DESC, name",
            {"id": session_id},
        )
        return {row["name"]: row for row in rows}

    def all_rows(self, table: str, session_id: int, size: int = 5000) -> Iterator[dict]:
        """Every row of a large table without holding them all in memory."""
        if table not in EXPORTS:
            raise ValueError(table)
        last = 0
        while rows := self._db.query(
            # The plus keeps SQLite from sorting the whole session for every page.
            f"SELECT * FROM {table} WHERE +session_id = ? AND id > ? ORDER BY id LIMIT ?",
            (session_id, last, size),
        ):
            yield from rows
            last = rows[-1]["id"]

    # -- one device --------------------------------------------------------------

    def session_device(self, session_id: int, mac: str) -> dict | None:
        rows = self._db.query(
            "SELECT * FROM session_devices WHERE session_id = ? AND mac = ?", (session_id, mac)
        )
        return _device_row(rows[0]) if rows else None

    def device_activity(self, session_id: int, mac: str) -> list[dict]:
        return self._db.query(
            "SELECT start, bytes_sent, bytes_received FROM device_activity "
            "WHERE session_id = ? AND mac = ? ORDER BY start",
            (session_id, mac),
        )

    def device_services(self, session_id: int, mac: str) -> list[dict]:
        return self._db.query(
            "SELECT service, bytes, first_seen, last_seen FROM device_services "
            "WHERE session_id = ? AND mac = ? ORDER BY bytes DESC",
            (session_id, mac),
        )

    def device_connections(self, session_id: int, ips: Sequence[str], limit: int) -> list[dict]:
        marks = ", ".join("?" * len(ips)) or "''"
        return self._db.query(
            f"SELECT * FROM connections WHERE session_id = ? AND (client_ip IN ({marks}) "
            f"OR server_ip IN ({marks})) ORDER BY bytes_sent + bytes_received DESC, id LIMIT ?",
            (session_id, *ips, *ips, limit),
        )

    def device_names(self, session_id: int, ips: Sequence[str], limit: int) -> list[dict]:
        marks = ", ".join("?" * len(ips)) or "''"
        return self._db.query(
            "SELECT name, sum(queries) AS queries, sum(failures) AS failures FROM dns_records "
            f"WHERE session_id = ? AND client_ip IN ({marks}) GROUP BY name "
            "ORDER BY queries DESC, name LIMIT ?",
            (session_id, *ips, limit),
        )

    def learned_activity(self, since: float) -> tuple[list[dict], list[dict]]:
        """Activity and services of every device in real captures, for `activity.learn`."""
        rows = self._db.query(
            "SELECT mac, start, sum(bytes_sent + bytes_received) AS bytes FROM device_activity "
            "WHERE start >= ? AND session_id IN (SELECT id FROM sessions WHERE mode = 'live') "
            "GROUP BY mac, start",
            (since,),
        )
        services = self._db.query(
            "SELECT DISTINCT mac, service FROM device_services WHERE last_seen >= ? "
            "AND session_id IN (SELECT id FROM sessions WHERE mode = 'live')",
            (since,),
        )
        return rows, services

    def known_names(self) -> set[str]:
        """Every name a device has or had, for the privacy mask."""
        rows = self._db.query(
            "SELECT hostname AS name FROM session_devices UNION "
            "SELECT label FROM session_devices UNION SELECT hostname FROM devices UNION "
            "SELECT label FROM devices"
        )
        return {row["name"] for row in rows} - {""}

    # -- changes made by the user ------------------------------------------------

    def judge_alert(self, session_id: int, number: int, reviewed: bool, verdict: str) -> bool:
        with self._db.transaction() as tx:
            return bool(
                tx.execute(
                    "UPDATE alerts SET reviewed = ?, verdict = ? "
                    "WHERE session_id = ? AND number = ?",
                    (reviewed, verdict, session_id, number),
                ).rowcount
            )

    def alert_origin(self, session_id: int, number: int) -> dict | None:
        rows = self._db.query(
            "SELECT key, kind, title, reviewed, verdict, "
            "(SELECT mode FROM sessions WHERE id = session_id) AS mode "
            "FROM alerts WHERE session_id = ? AND number = ?",
            (session_id, number),
        )
        return rows[0] if rows else None

    def mutes(self) -> list[dict]:
        rows = self._db.query(
            "SELECT * FROM mutes WHERE until IS NULL OR until > ? ORDER BY created_at DESC, id",
            (time.time(),),
        )
        return [
            {**row, "key": row["key"].removeprefix(DEMO_MUTE), "demo": row["key"] != key}
            for row in rows
            for key in (row["key"].removeprefix(DEMO_MUTE),)
        ]

    def mutes_for(self, demo: bool) -> dict[str, float | None]:
        return {row["key"]: row["until"] for row in self.mutes() if row["demo"] == demo}

    def add_mute(self, key: str, demo: bool, title: str, until: float | None) -> None:
        with self._db.transaction() as tx:
            tx.execute(
                "INSERT INTO mutes (key, title, until, created_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT DO UPDATE SET until = excluded.until, title = excluded.title",
                (DEMO_MUTE * demo + key, title, until, time.time()),
            )
            _mark_muted(tx, key, demo, True)

    def remove_mute(self, *, mute_id: int = 0, key: str = "", demo: bool = False) -> bool:
        with self._db.transaction() as tx:
            row = tx.execute(
                "SELECT id, key FROM mutes WHERE id = ? OR key = ?",
                (mute_id, DEMO_MUTE * demo + key),
            ).fetchone()
            if row is None:
                return False
            tx.execute("DELETE FROM mutes WHERE id = ?", (row[0],))
            _mark_muted(tx, row[1].removeprefix(DEMO_MUTE), row[1].startswith(DEMO_MUTE), False)
        return True

    def feedback(self) -> list[dict]:
        """How often each kind of alert turned out to be a false alarm."""
        return self._db.query(
            "SELECT kind, count(*) AS alerts, sum(verdict = 'false_alarm') AS false_alarms "
            "FROM alerts WHERE session_id IN (SELECT id FROM sessions WHERE mode <> 'demo') "
            "GROUP BY kind ORDER BY kind"
        )

    def rules(self) -> list[Rule]:
        rows = self._db.query("SELECT * FROM rules ORDER BY id")
        return [Rule(**{**row, "enabled": bool(row["enabled"])}) for row in rows]

    def save_rule(self, rule: Rule) -> int:
        """Adds a rule, or replaces it if it has an id. Returns 0 if that id is unknown."""
        values = asdict(rule)
        with self._db.transaction() as tx:
            if rule.id == 0:
                return tx.execute(
                    "INSERT INTO rules (name, kind, value, device, from_hour, to_hour, severity, "
                    "enabled) VALUES (:name, :kind, :value, :device, :from_hour, :to_hour, "
                    ":severity, :enabled)",
                    values,
                ).lastrowid
            changed = tx.execute(
                "UPDATE rules SET name = :name, kind = :kind, value = :value, device = :device, "
                "from_hour = :from_hour, to_hour = :to_hour, severity = :severity, "
                "enabled = :enabled WHERE id = :id",
                values,
            ).rowcount
        return rule.id if changed else 0

    def delete_rule(self, rule_id: int) -> bool:
        with self._db.transaction() as tx:
            return bool(tx.execute("DELETE FROM rules WHERE id = ?", (rule_id,)).rowcount)

    def delete_session(self, session_id: int) -> bool:
        with self._db.transaction() as tx:
            deleted = tx.execute("DELETE FROM sessions WHERE id = ?", (session_id,)).rowcount
        self._db.checkpoint()
        return bool(deleted)

    # -- device inventory --------------------------------------------------------

    def known_devices(self) -> dict[str, Device]:
        return {
            row["mac"]: Device(**{**row, "trusted": bool(row["trusted"])})
            for row in self._db.query(
                "SELECT mac, first_seen, last_seen, vendor, hostname, label, trusted FROM devices"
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
            tx.execute("DELETE FROM mutes WHERE until < ?", (now or time.time(),))
            for table, moment in (
                ("connections", "last_seen"), ("dns_records", "last_seen"), ("alerts", "last_seen"),
                ("tls_records", "last_seen"), ("device_services", "last_seen"),
                ("device_activity", "start"),
            ):  # fmt: skip
                tx.execute(
                    f"DELETE FROM {table} WHERE {moment} < ? AND session_id IN "
                    "(SELECT id FROM sessions WHERE mode = 'live' AND status = 'running')",
                    (cutoff,),
                )
        self._db.checkpoint()
        return deleted


def _only_known(tx, rows: Iterable, where: str, key: Callable[..., tuple]) -> list:
    return [row for row in rows if tx.execute(f"SELECT 1 FROM {where}", key(row)).fetchone()]


def _save_inventory(tx, devices: Iterable[Device]) -> None:
    tx.executemany(
        "INSERT INTO devices (mac, vendor, hostname, label, trusted, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET hostname = excluded.hostname, "
        "label = excluded.label, trusted = excluded.trusted, "
        "last_seen = max(last_seen, excluded.last_seen)",
        [
            (d.mac, d.vendor, d.hostname, d.label, d.trusted, d.first_seen, d.last_seen)
            for d in devices
        ],
    )


def _device_row(row: dict) -> dict:
    return {**row, "ips": json.loads(row["ips"]), "trusted": bool(row["trusted"])}


def _mark_muted(tx, key: str, demo: bool, muted: bool) -> None:
    """Alerts that are already stored follow the change."""
    tx.execute(
        "UPDATE alerts SET muted = ? WHERE (key = ? OR 'kind:' || kind = ?) "
        "AND session_id IN (SELECT id FROM sessions WHERE (mode = 'demo') = ?)",
        (muted, key, key, demo),
    )


def _alert_row(session_id: int, alert: Alert) -> dict:
    row = asdict(alert)
    for field in ("evidence", "benign", "next_steps"):
        row[field] = json.dumps(row[field], ensure_ascii=False)
    return {**row, "session_id": session_id, "severity": str(alert.severity)}
