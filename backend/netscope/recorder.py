"""Moves results from a running session into the database, a few seconds apart."""

from __future__ import annotations

import logging
import sqlite3
import time
from typing import TYPE_CHECKING

from netscope.db import Repository

if TYPE_CHECKING:
    from netscope.session import Session

log = logging.getLogger(__name__)

SAVE_EVERY = 5.0
REAL_MODES = ("live", "discovery")


class Recorder:
    """Belongs to one session."""

    def __init__(self, repository: Repository, session_id: int) -> None:
        self._repository = repository
        self._session_id = session_id
        self._saved_at = time.monotonic()
        self._saved_alerts: dict[int, tuple] = {}
        self.failed = False

    def save_if_due(self, session: Session) -> None:
        due = time.monotonic() - self._saved_at >= SAVE_EVERY
        if due or session.analyzer.flows.is_full:
            self.save(session)

    def save(self, session: Session) -> None:
        """A full disk must not stop the analysis, so failures are only reported."""
        # Copy under the lock, write without it: the dashboard never waits for the disk.
        with session.lock:
            analyzer = session.analyzer
            connections, dns, tls = analyzer.flows.drain()
            activity, services = analyzer.activity.drain()
            devices = list(analyzer.devices.devices.values())
            versions = {
                a.id: (a.last_seen, a.reviewed, a.muted, a.verdict) for a in analyzer.alerts.alerts
            }
            changed = [
                a for a in analyzer.alerts.alerts if self._saved_alerts.get(a.id) != versions[a.id]
            ]
            stats = analyzer.stats
            totals = {
                "first_packet_at": stats.first_ts or None,
                "last_packet_at": stats.last_ts or None,
                "packets": stats.packets,
                "bytes": stats.bytes,
            }
        try:
            self._repository.save_progress(
                self._session_id,
                status=session.status,
                error=session.error,
                connections=connections,
                dns=dns,
                tls=tls,
                activity=activity,
                services=services,
                devices=devices,
                alerts=changed,
                update_inventory=session.mode in REAL_MODES,
                **totals,
            )
            self._saved_alerts, self.failed = versions, False
        except sqlite3.Error:
            log.exception("Could not save session %s", self._session_id)
            self.failed = True
        self._saved_at = time.monotonic()
