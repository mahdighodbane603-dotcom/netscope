"""Stored sessions as CSV and JSON."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime

from netscope import __version__
from netscope.db import Repository

Mask = Callable[[dict], dict]
PIECE = 65_536  # characters sent at once

_TIMES = {"first_seen", "last_seen", "started_at", "ended_at", "first_packet_at", "last_packet_at"}
_INTERNAL = {"id", "session_id", "key"}
_COLUMNS = {
    "connections": [
        "client_ip", "server_ip", "server_name", "server_port", "transport", "service", "packets",
        "bytes_sent", "bytes_received", "first_seen", "last_seen",
    ],
    "dns": ["client_ip", "name", "type", "queries", "answers", "failures", "first_seen",
            "last_seen"],
    "tls": ["client_ip", "server_ip", "server_port", "name", "version", "connections",
            "first_seen", "last_seen"],
    "devices": ["mac", "ips", "vendor", "hostname", "label", "role", "trusted", "bytes_sent",
                "bytes_received", "first_seen", "last_seen"],
    "alerts": ["number", "severity", "kind", "title", "summary", "reviewed", "verdict", "muted",
               "first_seen", "last_seen"],
}  # fmt: skip


def rows_of(repository: Repository, session_id: int, what: str) -> Iterable[dict]:
    if what == "devices":
        return repository.session_devices(session_id)
    if what == "alerts":
        return repository.alerts(session_id)
    table = {"connections": "connections", "dns": "dns_records", "tls": "tls_records"}[what]
    return repository.all_rows(table, session_id)


def csv_lines(rows: Iterable[dict], what: str, mask: Mask) -> Iterator[str]:
    columns = _COLUMNS[what]
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(columns)
    yield "\ufeff"  # tells Excel that this is UTF-8
    for row in rows:
        row = mask(row)
        writer.writerow([_cell(column, row[column]) for column in columns])
        if buffer.tell() > PIECE:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue()


def _cell(column: str, value):
    if column in _TIMES:
        return _iso(value)
    if isinstance(value, list):
        value = " ".join(value)
    if isinstance(value, str):
        value = " ".join(value.split())
        # A name from the network must not become a formula in a spreadsheet.
        if value.startswith(("=", "+", "-", "@")):
            return "'" + value
    return value


def json_parts(
    repository: Repository, session: dict, health: dict | None, mask: Mask
) -> Iterator[str]:
    """Written piece by piece, because a session can have very many connections.

    Handing over a piece costs the web server far more than making a row, so many
    rows travel together.
    """
    waiting, size = [], 0
    for text in _json_texts(repository, session, health, mask):
        waiting.append(text)
        size += len(text)
        if size > PIECE:
            yield "".join(waiting)
            waiting, size = [], 0
    yield "".join(waiting)


def _json_texts(
    repository: Repository, session: dict, health: dict | None, mask: Mask
) -> Iterator[str]:
    head = {
        "made_by": f"NetScope {__version__}",
        "exported_at": _iso(datetime.now(UTC).timestamp()),
        "session": _clean(mask(session)),
        "health": health and mask(health),
    }
    yield json.dumps(head, ensure_ascii=False, indent=1)[:-2]
    for what in ("devices", "alerts", "connections", "dns", "tls"):
        yield f',\n "{what}": ['
        separator = "\n  "
        for row in rows_of(repository, session["id"], what):
            yield separator + json.dumps(_clean(mask(row)), ensure_ascii=False)
            separator = ",\n  "
        yield "\n ]"
    yield "\n}\n"


def _clean(row: dict) -> dict:
    return {
        key: _iso(value) if key in _TIMES else value
        for key, value in row.items()
        if key not in _INTERNAL
    }


def _iso(moment: float | None) -> str | None:
    if not moment:
        return None
    return datetime.fromtimestamp(moment, UTC).isoformat(timespec="milliseconds")
