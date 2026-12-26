"""The only ways an agent can look at data: a few fixed, read-only queries.

The model picks a lookup and fills in checked arguments. It never writes SQL.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netscope.db import ReadOnlyDatabase
from netscope.redact import Redactor

ROWS = 20
_FAILED_NAMES = 10
_TEXT = 160  # longer values are cut before they reach a model
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f]")
_SEVERITIES = {"critical": 0, "high": 1, "medium": 2, "info": 3}

Period = Literal["session", "today", "last_7_days"]
_PERIOD = Field(
    "session",
    description="session = the session on screen; today and last_7_days = every stored session "
    "of the same kind",
)


@dataclass
class Table:
    """The result of a lookup, for the model and for the person reading the answer."""

    title: str
    columns: list[str]
    rows: list[list[Any]]
    note: str = ""


class _Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Overview(_Arguments):
    """When the session ran, how much traffic it saw and how many alerts it raised."""


class TopTraffic(_Arguments):
    """Who or what used the most bandwidth, largest first."""

    group_by: Literal["device", "service", "destination"]
    period: Period = _PERIOD


class Devices(_Arguments):
    """Devices on the local network with addresses, maker and traffic."""

    search: str = Field("", max_length=100, description="Part of a name, IP or MAC address")


class Connections(_Arguments):
    """Who talked to whom, with service, port and amount of data."""

    search: str = Field(
        "", max_length=100, description="Device name, IP address, service such as SMB, or port"
    )
    sort: Literal["most_data", "most_recent"] = "most_data"
    period: Period = _PERIOD


class DnsLookups(_Arguments):
    """Names that devices looked up, and how often the name did not exist."""

    search: str = Field("", max_length=100, description="Part of a domain, a device name or an IP")
    sort: Literal["most_lookups", "most_failures", "most_recent"] = "most_lookups"
    period: Period = _PERIOD


class Alerts(_Arguments):
    """Alerts raised by the detection rules: open ones first, then by severity."""

    search: str = Field("", max_length=100, description="Device name, IP or MAC address")
    period: Period = _PERIOD


LOOKUPS: dict[str, type[_Arguments]] = {
    "overview": Overview,
    "top_traffic": TopTraffic,
    "devices": Devices,
    "connections": Connections,
    "dns_lookups": DnsLookups,
    "alerts": Alerts,
}


@dataclass
class _Scope:
    where: str
    parameters: dict[str, Any]
    title: str
    note: str = ""


@dataclass
class _Rows:
    """Collects rows; every column names the kind of value, so it can be masked."""

    columns: list[tuple[str, str]]  # heading, field name known to the Redactor
    rows: list[list[Any]] = field(default_factory=list)


class Lookups:
    """Answers lookups about one session. With `redactor`, only stand-ins leave here."""

    def __init__(
        self, database: ReadOnlyDatabase, session_id: int, redactor: Redactor | None = None
    ) -> None:
        self._db = database
        self._session_id = session_id
        self._redactor = redactor
        if redactor:
            rows = database.query(
                "SELECT hostname AS name FROM session_devices "
                "UNION SELECT label FROM session_devices"
            )
            redactor.remember(row["name"] for row in rows)

    def run(self, name: str, arguments: dict[str, Any], *, widen: bool = False) -> Table:
        """Raises ValueError when the lookup does not exist or an argument is wrong.

        Small models often search for something that is not there and then conclude
        that nothing was recorded. With `widen`, they get everything instead, and a
        note that says so.
        """
        if name not in LOOKUPS:
            raise ValueError(f"There is no lookup called {name!r}.")
        checked = LOOKUPS[name](**arguments)
        if self._redactor and getattr(checked, "search", ""):
            checked.search = self._redactor.restore(checked.search)
        lookup = getattr(self, f"_{name}")
        table = lookup(checked)
        if not widen:
            return table
        if not table.rows and getattr(checked, "search", "").strip():
            checked.search = ""
            table = lookup(checked)
            if table.rows:
                # The search text stays out of the note, which the model may trust.
                table.note = (
                    "Nothing matched the search, so what it asked for is not in this data. "
                    f"These are the entries without that search. {table.note}"
                ).strip()
        if name == "dns_lookups":
            self._add_failed_names(table, checked)
        return table

    def _add_failed_names(self, table: Table, asked: DnsLookups) -> None:
        """Puts the names that do not exist below a list that leaves them out, because of
        its search or because other names were looked up more often."""
        everything = DnsLookups(sort="most_failures", period=asked.period)
        known = {tuple(row) for row in table.rows}
        column = table.columns.index("Name did not exist")
        failed = [row for row in self._dns_lookups(everything).rows if row[column]]
        extra = [row for row in failed if tuple(row) not in known][:_FAILED_NAMES]
        if extra:
            table.rows += extra
            table.note += (
                f" Added at the end: {len(extra)} of the names that did not "
                "exist, asked by any device."
            )

    def mask_text(self, text: str) -> str:
        """Hides addresses and known device names in something the user typed."""
        if not self._redactor:
            return text
        return self._redactor.apply(text)

    # -- lookups -----------------------------------------------------------------

    def _overview(self, _: Overview) -> Table:
        session = self._db.query("SELECT * FROM sessions WHERE id = ?", (self._session_id,))[0]
        alerts = {
            row["severity"]: row["n"]
            for row in self._db.query(
                "SELECT severity, count(*) AS n FROM alerts WHERE session_id = ? GROUP BY severity",
                (self._session_id,),
            )
        }
        found = _Rows([("Fact", "type"), ("Value", "text")])
        kind = {"demo": "synthetic demo traffic", "pcap": "capture file"}
        found.rows = [
            ["Kind of session", kind.get(session["mode"], "real network")],
            ["State", "still recording" if session["ended_at"] is None else "ended"],
            ["First packet", _when(session["first_packet_at"])],
            ["Last packet", _when(session["last_packet_at"])],
            ["Data seen", _size(session["bytes"])],
            ["Packets", session["packets"]],
            ["Devices", self._count("session_devices")],
            ["Connections", self._count("connections")],
            ["Alerts", ", ".join(f"{alerts[s]} {s}" for s in _SEVERITIES if s in alerts) or "none"],
        ]
        return self._table("Overview of the session", found)

    def _top_traffic(self, wanted: TopTraffic) -> Table:
        scope = self._scope(wanted.period)
        if wanted.group_by == "device":
            rows = self._db.query(
                "SELECT mac, max(coalesce(nullif(label, ''), hostname)) AS name, vendor, "
                "max(role) AS role, ips, "
                "sum(bytes_sent) AS sent, sum(bytes_received) AS received FROM session_devices "
                f"WHERE {scope.where} GROUP BY mac "
                "ORDER BY sent + received DESC",
                scope.parameters,
            )
            # The router passes on the traffic of all others, so it would always win.
            devices = [row for row in rows if row["role"] != "gateway"]
            found = _Rows([
                ("Device", "name"), ("Maker", "vendor"), ("IP address", "ip"),
                ("Total", "size"), ("Sent", "size"), ("Received", "size"),
            ])  # fmt: skip
            for row in devices[:ROWS]:
                found.rows.append([
                    row["name"] or "", row["vendor"],
                    ", ".join(json.loads(row["ips"])[:2]),
                    _size(row["sent"] + row["received"]), _size(row["sent"]),
                    _size(row["received"]),
                ])  # fmt: skip
            note = scope.note
            if len(devices) < len(rows):
                note = f"The router is left out: it only passes on traffic of others. {note}"
            title = f"Traffic per device, {scope.title}"
            return self._table(title, found, len(devices), note.strip())

        column = {"service": "service", "destination": "server_ip"}[wanted.group_by]
        rows = self._db.query(
            f"SELECT {column} AS item, group_concat(DISTINCT service) AS services, "
            "sum(bytes_sent) AS sent, sum(bytes_received) AS received, "
            "count(DISTINCT client_ip) AS clients FROM connections "
            f"WHERE {scope.where} GROUP BY {column} ORDER BY sent + received DESC",
            scope.parameters,
        )
        total = sum(row["sent"] + row["received"] for row in rows) or 1
        if wanted.group_by == "service":
            found = _Rows([("Service", "service"), ("Total", "size"), ("Share", "size"),
                           ("Devices using it", "size")])  # fmt: skip
        else:
            found = _Rows([("Destination", "ip"), ("Services", "service"), ("Total", "size"),
                           ("Share", "size"), ("Devices using it", "size")])  # fmt: skip
        for row in rows[:ROWS]:
            amount = row["sent"] + row["received"]
            values = [_size(amount), f"{amount / total:.0%}", row["clients"]]
            first = [row["item"]] + ([row["services"]] if wanted.group_by == "destination" else [])
            found.rows.append(first + values)
        title = f"Traffic per {wanted.group_by}, {scope.title}"
        return self._table(title, found, len(rows), scope.note)

    def _devices(self, wanted: Devices) -> Table:
        rows = self._db.query(
            "SELECT * FROM session_devices WHERE session_id = ? "
            "ORDER BY bytes_sent + bytes_received DESC",
            (self._session_id,),
        )
        needle = wanted.search.lower()
        if needle:
            rows = [
                row
                for row in rows
                if needle in f"{row['label']}\n{row['hostname']}\n{row['mac']}".lower()
                or self._address_matches(needle, json.loads(row["ips"]))
            ]
        found = _Rows([
            ("Device", "name"), ("Maker", "vendor"), ("Role", "role"), ("MAC address", "mac"),
            ("IP address", "ip"), ("Traffic", "size"), ("First seen", "time"),
            ("Last seen", "time"),
        ])  # fmt: skip
        for row in rows[:ROWS]:
            found.rows.append([
                row["label"] or row["hostname"], row["vendor"], row["role"], row["mac"],
                ", ".join(json.loads(row["ips"])[:4]),
                _size(row["bytes_sent"] + row["bytes_received"]),
                _when(row["first_seen"]), _when(row["last_seen"]),
            ])  # fmt: skip
        return self._table(_searched("Devices", wanted.search), found, len(rows))

    def _connections(self, wanted: Connections) -> Table:
        scope = self._scope(wanted.period)
        self._narrow(scope, wanted.search, ("client_ip", "server_ip"), "service", port=True)
        order = {"most_data": "bytes_sent + bytes_received", "most_recent": "last_seen"}
        rows = self._db.query(
            f"SELECT * FROM connections WHERE {scope.where} "
            f"ORDER BY {order[wanted.sort]} DESC, id LIMIT {ROWS}",
            scope.parameters,
        )
        total = self._db.query(
            f"SELECT count(*) AS n FROM connections WHERE {scope.where}", scope.parameters
        )[0]["n"]
        names = self._names()
        found = _Rows([
            ("From", "ip"), ("From device", "name"), ("To", "ip"), ("To device", "name"),
            ("Server name", "name"), ("Service", "service"), ("Port", "size"),
            ("Sent", "size"), ("Received", "size"), ("First seen", "time"), ("Last seen", "time"),
        ])  # fmt: skip
        for row in rows:
            found.rows.append([
                row["client_ip"], names.get(row["client_ip"], ""), row["server_ip"],
                names.get(row["server_ip"], ""), row["server_name"], row["service"],
                f"{row['server_port']}/{row['transport']}", _size(row["bytes_sent"]),
                _size(row["bytes_received"]), _when(row["first_seen"]), _when(row["last_seen"]),
            ])  # fmt: skip
        title = _searched("Connections", wanted.search) + f", {scope.title}"
        return self._table(title, found, total, scope.note)

    def _dns_lookups(self, wanted: DnsLookups) -> Table:
        scope = self._scope(wanted.period)
        count = "SELECT count(*) AS n, count(CASE WHEN failures > 0 THEN 1 END) AS failed "
        count += "FROM dns_records WHERE "
        everything = self._db.query(count + scope.where, scope.parameters)[0]
        self._narrow(scope, wanted.search, ("client_ip",), "name")
        order = {
            "most_lookups": "queries", "most_failures": "failures", "most_recent": "last_seen"
        }  # fmt: skip
        rows = self._db.query(
            f"SELECT * FROM dns_records WHERE {scope.where} "
            f"ORDER BY {order[wanted.sort]} DESC, id LIMIT {ROWS}",
            scope.parameters,
        )
        total = self._db.query(count + scope.where, scope.parameters)[0]["n"]
        names = self._names()
        found = _Rows([
            ("Name", "name"), ("Type", "type"), ("Asked by", "ip"), ("Device", "name"),
            ("Lookups", "size"), ("Name did not exist", "size"), ("Last asked", "time"),
        ])  # fmt: skip
        for row in rows:
            found.rows.append([
                row["name"], row["type"], row["client_ip"], names.get(row["client_ip"], ""),
                row["queries"], row["failures"], _when(row["last_seen"]),
            ])  # fmt: skip
        title = _searched("DNS lookups", wanted.search) + f", {scope.title}"
        # Said in words, because the failed ones can be outside the rows shown.
        note = (
            f"In all lookups of {scope.title}, {everything['failed']} of {everything['n']} "
            "entries had a name that did not exist."
        )
        if everything["failed"] and (wanted.search or wanted.sort != "most_failures"):
            note += " To see them, sort by most_failures without a search."
        return self._table(title, found, total, f"{note} {scope.note}".strip())

    def _alerts(self, wanted: Alerts) -> Table:
        scope = self._scope(wanted.period)
        rows = self._db.query(f"SELECT * FROM alerts WHERE {scope.where}", scope.parameters)
        rows.sort(
            key=lambda r: (r["reviewed"] or r["muted"], _SEVERITIES[r["severity"]], -r["last_seen"])
        )
        if wanted.search:
            pattern = self._mentions(wanted.search)
            rows = [
                r for r in rows if pattern.search(f"{r['title']} {r['summary']} {r['evidence']}")
            ]
        found = _Rows([
            ("Alert", "size"), ("Severity", "severity"), ("Title", "text"), ("Summary", "text"),
            ("Measured", "text"), ("Time", "time"), ("Reviewed", "size"),
        ])  # fmt: skip
        for row in rows[:ROWS]:
            measured = "; ".join(
                f"{e['label']}: {e['observed']}" for e in json.loads(row["evidence"])
            )
            state = "yes" if row["reviewed"] else "muted" if row["muted"] else "no"
            found.rows.append([
                row["number"], row["severity"], row["title"], row["summary"], measured,
                _when(row["first_seen"]), state,
            ])  # fmt: skip
        title = _searched("Alerts", wanted.search) + f", {scope.title}"
        return self._table(title, found, len(rows), scope.note)

    # -- helpers -----------------------------------------------------------------

    def _count(self, table: Literal["session_devices", "connections"]) -> int:
        sql = f"SELECT count(*) AS n FROM {table} WHERE session_id = ?"
        return self._db.query(sql, (self._session_id,))[0]["n"]

    def _scope(self, period: Period) -> _Scope:
        parameters: dict[str, Any] = {"session": self._session_id}
        if period == "session":
            return _Scope("session_id = :session", parameters, "this session")
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        since = midnight.timestamp() if period == "today" else time.time() - 7 * 86_400
        # Demo traffic never mixes with real traffic.
        return _Scope(
            "last_seen >= :since AND session_id IN (SELECT id FROM sessions WHERE mode = "
            "(SELECT mode FROM sessions WHERE id = :session))",
            {**parameters, "since": since},
            "today" if period == "today" else "last 7 days",
            "Totals are stored per session, so traffic from just before this period can be "
            "included.",
        )

    def _names(self) -> dict[str, str]:
        rows = self._db.query(
            "SELECT ips, label, hostname FROM session_devices WHERE session_id = ?",
            (self._session_id,),
        )
        return {
            ip: row["label"] or row["hostname"]
            for row in rows
            for ip in json.loads(row["ips"])
            if row["label"] or row["hostname"]
        }

    def _narrow(
        self, scope: _Scope, search: str, addresses: tuple[str, ...], text: str, port: bool = False
    ) -> None:
        """Adds a search to a scope. Device names are translated to addresses."""
        search = search.strip()
        if not search:
            return
        known = [ip for ip, name in self._names().items() if search.lower() in name.lower()]
        for number, ip in enumerate([search, *known]):
            scope.parameters[f"ip{number}"] = ip
        options = ", ".join(f":ip{number}" for number in range(len(known) + 1))
        matches = [f"{column} IN ({options})" for column in addresses]
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        scope.parameters["like"] = f"%{escaped}%"
        matches.append(f"{text} LIKE :like ESCAPE '\\'")
        if port and search.isdecimal():
            scope.parameters["port"] = int(search[:6])
            matches.append("server_port = :port")
        scope.where += f" AND ({' OR '.join(matches)})"

    def _mentions(self, search: str) -> re.Pattern:
        """Matches texts about a device by any of its names and addresses."""
        words = {search.strip()}
        for row in self._db.query(
            "SELECT * FROM session_devices WHERE session_id = ?", (self._session_id,)
        ):
            own = {row["mac"], row["label"], row["hostname"], *json.loads(row["ips"])} - {""}
            if search.strip().lower() in {word.lower() for word in own}:
                words |= own
        options = "|".join(re.escape(word) for word in words)
        return re.compile(rf"(?<![\w.:-])(?:{options})(?![\w:-]|\.\w)", re.I)

    @staticmethod
    def _address_matches(needle: str, ips: list[str]) -> bool:
        # A complete address must not also match longer ones: .1 is not .17
        complete = needle.count(".") == 3 and not needle.endswith(".")
        return needle in ips if complete else any(needle in ip for ip in ips)

    def _table(self, title: str, found: _Rows, total: int = 0, note: str = "") -> Table:
        rows = [
            [self._clean(value, name) for value, (_, name) in zip(row, found.columns, strict=True)]
            for row in found.rows
        ]
        if total > len(rows):
            note = f"Showing {len(rows)} of {total}. {note}".strip()
        heading = [heading for heading, _ in found.columns]
        return Table(self.mask_text(title), heading, rows, note)

    def _clean(self, value: Any, name: str) -> Any:
        if not isinstance(value, str):
            return value
        value = _CONTROL.sub("", value)
        if self._redactor:
            value = self._redactor.apply(value, name)
        return value if len(value) <= _TEXT else value[:_TEXT] + "…"


def _searched(title: str, search: str) -> str:
    return f"{title} matching “{search.strip()}”" if search.strip() else title


def _when(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "unknown"


def _size(size: float) -> str:
    """Written like in the dashboard, so both always show the same number."""
    units = ["B", "kB", "MB", "GB", "TB"]
    while size >= 1000 and len(units) > 1:
        size /= 1000
        units.pop(0)
    digits = 0 if size >= 100 or units[0] == "B" else 1 if size >= 10 else 2
    return f"{round(size, digits):g} {units[0]}"
