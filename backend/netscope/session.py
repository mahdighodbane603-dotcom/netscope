"""Runs one capture source at a time in a background thread."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from dataclasses import asdict
from itertools import islice
from pathlib import Path
from threading import Event, Lock, Thread

from netscope import discovery
from netscope.analyzer import Analyzer
from netscope.models import RawFrame
from netscope.netutil import is_local
from netscope.sources import live
from netscope.sources.demo import CYCLE, DemoNetwork
from netscope.sources.pcap import PcapError, read_pcap
from netscope.store import DeviceStore

log = logging.getLogger(__name__)

Batches = Iterator[list[RawFrame]]
_SAVE_EVERY = 30.0
_ALERTS_SHOWN = 200


class Session:
    """An analyzer plus the thread that feeds it."""

    def __init__(
        self,
        mode: str,
        label: str,
        analyzer: Analyzer,
        source: Callable[[Session], Batches] | None = None,
        on_save: Callable[[Session], None] | None = None,
        cleanup: Callable[[], None] | None = None,
    ) -> None:
        self.mode, self.label = mode, label
        self.analyzer = analyzer
        self.lock = Lock()
        self.status = "running" if source else "ready"
        self.error = ""
        self._stop = Event()
        self._source, self._on_save, self._cleanup = source, on_save, cleanup
        self._thread = Thread(target=self._run, name=f"netscope-{mode}", daemon=True)

    def start(self) -> None:
        if self._source:
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
        if self.status in ("running", "ready"):
            self.status = "stopped"

    def stopped(self) -> bool:
        return self._stop.is_set()

    def wait(self, seconds: float) -> None:
        self._stop.wait(seconds)

    def feed(self, batch: list[RawFrame]) -> None:
        with self.lock:
            for frame in batch:
                self.analyzer.feed(frame)

    def _run(self) -> None:
        saved_at = time.monotonic()
        try:
            for batch in self._source(self):
                self.feed(batch)
                if self._stop.is_set():
                    break
                if self._on_save and time.monotonic() - saved_at > _SAVE_EVERY:
                    self._on_save(self)
                    saved_at = time.monotonic()
            self.status = "stopped" if self._stop.is_set() else "finished"
        except (PcapError, live.CaptureError) as error:
            self.status, self.error = "error", str(error)
        except Exception:
            log.exception("The %s session failed", self.mode)
            self.status = "error"
            self.error = "Something went wrong while analysing. See the terminal for details."
        finally:
            if self._on_save:
                self._on_save(self)
            if self._cleanup:
                self._cleanup()


class SessionManager:
    def __init__(self, store: DeviceStore) -> None:
        self._store = store
        self._lock = Lock()  # serialises switching between sessions
        self.session: Session | None = None

    # -- starting and stopping ---------------------------------------------------

    def start_demo(self, history: int = CYCLE) -> None:
        def source(session: Session) -> Batches:
            start = int(time.time()) - history
            seconds = DemoNetwork(start).seconds()
            yield from islice(seconds, history)  # ten minutes of past, at once
            for offset, frames in enumerate(seconds, start=history):
                session.wait(max(start + offset + 1 - time.time(), 0))
                if session.stopped():
                    return
                yield frames

        self._switch(Session("demo", "Synthetic home network", Analyzer(), source))

    def start_pcap(self, path: Path, name: str) -> None:
        """Takes ownership of `path`: it is deleted once it has been read."""

        def source(session: Session) -> Batches:
            frames = read_pcap(path)
            while batch := list(islice(frames, 1000)):
                yield batch
                time.sleep(0)  # let the dashboard read progress in between

        self._switch(
            Session(
                "pcap",
                name,
                Analyzer(keep_all=True),
                source,
                cleanup=lambda: path.unlink(missing_ok=True),
            )
        )

    def start_live(self, interface_id: str) -> None:
        interface = next((i for i in live.list_interfaces() if i.id == interface_id), None)
        if interface is None:
            raise live.CaptureError("That network interface is not available.")
        self._switch(
            lambda: Session(
                "live",
                interface.name,
                self._real_network_analyzer(),
                lambda session: live.capture(interface_id, session.stopped),
                on_save=self._save_devices,
            )
        )

    def scan_network(self) -> dict:
        """Adds discovered devices to the live session, or to a new one."""
        target = discovery.current_target()
        neighbours = discovery.scan(target)
        session = self.session
        if not (session and session.mode in ("live", "discovery") and session.status != "error"):
            self._switch(
                lambda: Session("discovery", "Network scan", self._real_network_analyzer())
            )
            session = self.session
        now = time.time()
        with session.lock:
            for ip, mac in neighbours:
                session.analyzer.add_neighbour(ip, mac, now)
        self._save_devices(session)
        return {"network": str(target.network), "found": len({mac for _, mac in neighbours})}

    def stop(self) -> None:
        with self._lock:
            if self.session:
                self.session.stop()

    def _switch(self, session: Session | Callable[[], Session]) -> None:
        with self._lock:
            if self.session:
                self.session.stop()
            # Built after the old session saved its devices, so none look new.
            self.session = session if isinstance(session, Session) else session()
            self.session.start()

    def _real_network_analyzer(self) -> Analyzer:
        known = self._store.load()
        analyzer = Analyzer(
            known_macs=known,
            gateway_ip=live.default_gateway(),
            own_macs=frozenset(mac for mac, _ in discovery.own_addresses().values() if mac),
        )
        analyzer.devices.remembered = known
        return analyzer

    def _save_devices(self, session: Session) -> None:
        with session.lock:
            devices = list(session.analyzer.devices.devices.values())
        self._store.save(devices)

    # -- changes made by the user ------------------------------------------------

    def rename_device(self, mac: str, label: str) -> bool:
        session = self.session
        if not session:
            return False
        with session.lock:
            device = session.analyzer.devices.devices.get(mac)
            if device is None:
                return False
            device.label = label
        if session.mode in ("live", "discovery"):
            self._store.save([device])
        return True

    def review_alert(self, alert_id: int, reviewed: bool) -> bool:
        session = self.session
        if not session:
            return False
        with session.lock:
            alert = session.analyzer.alerts.get(alert_id)
            if alert:
                alert.reviewed = reviewed
        return alert is not None

    def forget_devices(self) -> None:
        self._store.forget_all()

    # -- reading -----------------------------------------------------------------

    def snapshot(self, window: int = 300) -> dict:
        session = self.session
        if session is None:
            return {"mode": "idle", "status": "idle"}
        with session.lock:
            return _snapshot(session, window)


def _snapshot(session: Session, window: int) -> dict:
    analyzer = session.analyzer
    stats, registry = analyzer.stats, analyzer.devices
    if session.mode == "pcap":
        start, end = stats.first_ts, stats.last_ts
        # A file has no "now": show the average over the whole capture.
        rate = stats.bytes / max(end - start, 1)
    else:
        # The current second is incomplete and would look like a drop.
        end = time.time() - 1 if session.status == "running" else stats.last_ts
        start = max(end - window, min(stats.first_ts or end, end - 60))
        recent = stats.series.series(end - 4, end)
        rate = sum(sum(recent[d]) for d in ("download", "upload", "local")) / len(recent["times"])

    names = {
        ip: device.label or device.hostname
        for device in registry.devices.values()
        for ip in device.ips
    }
    return {
        "mode": session.mode,
        "status": session.status,
        "source": session.label,
        "error": session.error,
        "packets": stats.packets,
        "bytes": stats.bytes,
        "undecodable": analyzer.undecodable,
        "first_ts": stats.first_ts,
        "last_ts": stats.last_ts,
        "rate": rate,
        "series": stats.series.series(start, end) if stats.packets else None,
        "protocols": [
            {"protocol": name, "bytes": size} for name, size in stats.protocols.most_common()
        ],
        "talkers": [
            {
                "ip": ip,
                "hostname": names.get(ip, ""),
                "local": is_local(ip),
                "bytes": size,
                "sent": stats.sent.counts[ip],
                "received": stats.received.counts[ip],
            }
            for ip, size in stats.hosts.top(10)
        ],
        "dns": {
            "queries": stats.dns_queries,
            "responses": stats.dns_responses,
            "failures": stats.dns_failures,
            "unique": len(stats.domains.counts),
            "domains": [{"name": n, "count": c} for n, c in stats.domains.top(12)],
            "clients": [
                {"ip": ip, "hostname": names.get(ip, ""), "count": c}
                for ip, c in stats.dns_clients.top(8)
            ],
            "recent": [dict(entry) for entry in stats.recent_dns],
        },
        "devices": [asdict(d) for d in registry.devices.values()],
        "alerts": [asdict(a) for a in list(analyzer.alerts.alerts)[-_ALERTS_SHOWN:]][::-1],
    }
