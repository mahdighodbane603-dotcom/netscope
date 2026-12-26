"""Remembers real devices between sessions, so "new" keeps its meaning.

Only the inventory is stored. Packets, DNS names and alerts are never written
to disk, and demo or PCAP devices never end up here.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path
from threading import Lock

from netscope.models import Device


class DeviceStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        with self._lock, self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS devices ("
                "mac TEXT PRIMARY KEY, hostname TEXT NOT NULL DEFAULT '', "
                "label TEXT NOT NULL DEFAULT '', first_seen REAL, last_seen REAL)"
            )

    def load(self) -> dict[str, Device]:
        with self._lock:
            rows = self._db.execute(
                "SELECT mac, first_seen, last_seen, hostname, label FROM devices"
            ).fetchall()
        return {r[0]: Device(r[0], r[1], r[2], hostname=r[3], label=r[4]) for r in rows}

    def save(self, devices: Iterable[Device]) -> None:
        rows = [(d.mac, d.hostname, d.label, d.first_seen, d.last_seen) for d in devices]
        with self._lock, self._db:
            self._db.executemany(
                "INSERT INTO devices (mac, hostname, label, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (mac) DO UPDATE SET "
                "hostname = excluded.hostname, label = excluded.label, "
                "last_seen = max(last_seen, excluded.last_seen)",
                rows,
            )

    def forget_all(self) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM devices")

    def close(self) -> None:
        with self._lock:
            self._db.close()
