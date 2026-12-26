"""Runs one capture source at a time in a background thread."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Iterator
from dataclasses import asdict
from itertools import islice
from pathlib import Path
from threading import Event, Lock, Thread

from netscope import discovery
from netscope.analyzer import Analyzer
from netscope.db import Repository
from netscope.models import RawFrame
from netscope.netutil import is_local
from netscope.packets import CaptureStore, PacketWriter
from netscope.recorder import REAL_MODES, Recorder
from netscope.sources import live
from netscope.sources.demo import CYCLE, DemoNetwork
from netscope.sources.pcap import PcapError, read_pcap
from netscope.wireshark import Wireshark, WiresharkError

log = logging.getLogger(__name__)

Batches = Iterator[list[RawFrame]]
Source = Callable[["Session"], Batches]
_ALERTS_SHOWN = 200


class SessionBusyError(RuntimeError):
    """The action does not fit the current session. Shown to the user."""


class Session:
    """An analyzer, the thread that feeds it and the recorder that saves it."""

    def __init__(
        self,
        mode: str,
        label: str,
        analyzer: Analyzer,
        source: Source | None = None,
        cleanup: Callable[[Session], None] | None = None,
    ) -> None:
        self.id = 0
        self.mode, self.label = mode, label
        self.analyzer = analyzer
        self.recorder: Recorder | None = None
        self.packets: PacketWriter | None = None  # only if the user wants to keep packets
        self.lock = Lock()
        self.status = "running" if source else "ready"
        self.error = ""
        self._stop = Event()
        self._source, self._cleanup = source, cleanup
        self._thread = Thread(target=self._run, name=f"netscope-{mode}", daemon=True)

    def start(self) -> None:
        if self._source:
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)
        elif self.status == "ready":
            self.status = "stopped"
            self.save()

    def stopped(self) -> bool:
        return self._stop.is_set()

    def wait(self, seconds: float) -> None:
        self._stop.wait(seconds)

    def save(self) -> None:
        if self.recorder:
            self.recorder.save(self)

    def _run(self) -> None:
        try:
            for batch in self._source(self):
                with self.lock:
                    for frame in batch:
                        self.analyzer.feed(frame)
                if self.packets:
                    self._keep(batch)
                if self._stop.is_set():
                    break
                if self.recorder:
                    self.recorder.save_if_due(self)
            self.status = "stopped" if self._stop.is_set() else "finished"
        except (PcapError, live.CaptureError) as error:
            self.status, self.error = "error", str(error)
        except Exception:
            log.exception("The %s session failed", self.mode)
            self.status = "error"
            self.error = "Something went wrong while analysing. See the terminal for details."
        finally:
            if self.packets:
                self.packets.close()
            self.save()
            if self._cleanup:
                self._cleanup(self)

    def _keep(self, batch: list[RawFrame]) -> None:
        try:
            self.packets.write(batch)
        except OSError:  # a full disk must not stop the analysis
            log.exception("Could not save packets")
            self.packets.full = True
            with contextlib.suppress(OSError):
                self.packets.close()


class SessionManager:
    def __init__(
        self, repository: Repository, captures: CaptureStore, wireshark: Wireshark
    ) -> None:
        self._repository = repository
        self._captures, self._wireshark = captures, wireshark
        self._lock = Lock()  # serialises switching between sessions
        self.session: Session | None = None

    # -- starting and stopping ---------------------------------------------------

    def start_demo(self, history: int = CYCLE, keep_packets: bool = False) -> int:
        def source(session: Session) -> Batches:
            start = int(time.time()) - history
            seconds = DemoNetwork(start).seconds()
            yield from islice(seconds, history)  # ten minutes of past, at once
            for offset, frames in enumerate(seconds, start=history):
                session.wait(max(start + offset + 1 - time.time(), 0))
                if session.stopped():
                    return
                yield frames

        return self._switch(
            lambda: Session("demo", "Synthetic home network", Analyzer(), source), keep_packets
        )

    def start_pcap(self, path: Path, name: str, keep_packets: bool = False) -> int:
        """Takes ownership of `path`: it is kept or deleted once it has been read."""

        def source(session: Session) -> Batches:
            frames = read_pcap(path)
            while batch := list(islice(frames, 1000)):
                yield batch
                time.sleep(0)  # let the dashboard read progress in between

        def cleanup(session: Session) -> None:
            if session.status == "finished":
                self._save_protocols(session.id, path)
            if keep_packets and session.status != "error":
                self._captures.adopt(session.id, path)
            path.unlink(missing_ok=True)

        return self._switch(lambda: Session("pcap", name, Analyzer(keep_all=True), source, cleanup))

    def start_live(self, interface_id: str, keep_packets: bool = False) -> int:
        interface = next((i for i in live.list_interfaces() if i.id == interface_id), None)
        if interface is None:
            raise live.CaptureError("That network interface is not available.")
        return self._switch(
            lambda: Session(
                "live",
                interface.name,
                self._real_network_analyzer(),
                lambda session: live.capture(interface_id, session.stopped),
            ),
            keep_packets,
        )

    def _save_protocols(self, session_id: int, path: Path) -> None:
        """A deeper look with TShark, if it is there. Never a reason to fail."""
        if self._wireshark.tshark:
            with contextlib.suppress(WiresharkError):
                self._repository.save_protocols(session_id, self._wireshark.protocols(path))

    def protocols(self, session_id: int) -> dict | None:
        """TShark's overview: stored, or made now if the packets were kept."""
        stored = self._repository.protocols(session_id)
        path = self._captures.path(session_id)
        if stored or not path or not self._wireshark.tshark:
            return stored
        details = self._wireshark.protocols(path)
        session = self.session
        if not (session and session.id == session_id and session.status == "running"):
            self._repository.save_protocols(session_id, details)
        return details

    def scan_target(self, interface_id: str = "") -> discovery.Target:
        if not interface_id:
            return discovery.current_target()
        interface = next((i for i in live.list_interfaces() if i.id == interface_id), None)
        if interface is None:
            raise live.CaptureError("That network interface is not available.")
        return discovery.current_target(interface.ip)

    def scan_network(self, interface_id: str = "") -> dict:
        """Adds discovered devices to the live session, or to a new one."""
        target = self.scan_target(interface_id)
        neighbours = discovery.scan(target)
        session = self.session
        if not (session and session.mode in REAL_MODES and session.status in ("running", "ready")):
            self._switch(
                lambda: Session("discovery", "Network scan", self._real_network_analyzer())
            )
            session = self.session
        now = time.time()
        with session.lock:
            for ip, mac in neighbours:
                session.analyzer.add_neighbour(ip, mac, now)
        session.save()
        return {
            "session_id": session.id,
            "network": str(target.network),
            "found": len({mac for _, mac in neighbours}),
        }

    def stop(self) -> None:
        with self._lock:
            if self.session:
                self.session.stop()

    def _switch(self, build: Callable[[], Session], write_packets: bool = False) -> int:
        with self._lock:
            if self.session:
                self.session.stop()
            # Built after the old session saved its devices, so none look new.
            session = build()
            session.id = self._repository.create_session(
                session.mode, session.label, session.status
            )
            session.recorder = Recorder(self._repository, session.id)
            if write_packets:
                session.packets = self._captures.create(session.id)
            self.session = session
            session.start()
            return session.id

    def _real_network_analyzer(self) -> Analyzer:
        known = self._repository.known_devices()
        analyzer = Analyzer(
            known_macs=known,
            gateway_ip=live.default_gateway(),
            own_macs=frozenset(mac for mac, _ in discovery.own_addresses().values() if mac),
        )
        analyzer.devices.remembered = known
        return analyzer

    # -- changes made by the user ------------------------------------------------

    def rename_device(self, mac: str, label: str) -> bool:
        session = self.session
        known = self._repository.known_devices().get(mac)
        if known:
            known.label = label
            self._repository.save_devices([known])
        device = None
        if session:
            with session.lock:
                device = session.analyzer.devices.devices.get(mac)
                if device:
                    device.label = label
            if device:
                session.save()
        return bool(known or device)

    def review_alert(self, session_id: int, number: int, reviewed: bool) -> bool:
        session = self.session
        if session and session.id == session_id:
            with session.lock:
                alert = session.analyzer.alerts.get(number)
                if alert:
                    alert.reviewed = reviewed
            session.save()
        return self._repository.review_alert(session_id, number, reviewed)

    def forget_devices(self) -> int:
        session = self.session
        if session and session.mode in REAL_MODES and session.status in ("running", "ready"):
            raise SessionBusyError("Stop the current capture first; it is using the device list.")
        return self._repository.forget_devices()

    def delete_session(self, session_id: int) -> bool:
        with self._lock:
            if self.session and self.session.id == session_id:
                self.session.stop()
                self.session = None
        self._captures.delete(session_id)
        return self._repository.delete_session(session_id)

    # -- reading -----------------------------------------------------------------

    def snapshot(self, window: int = 300) -> dict:
        session = self.session
        if session is None:
            return {"mode": "idle", "status": "idle"}
        with session.lock:
            snapshot = build_snapshot(session, window)
        packets = session.packets
        snapshot["packets_kept"] = self._captures.path(session.id) is not None
        snapshot["packets_full"] = bool(packets and packets.full)
        return snapshot


def build_snapshot(session: Session, window: int) -> dict:
    """Everything the dashboard shows. The caller holds the session's lock."""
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
        "session_id": session.id,
        "mode": session.mode,
        "status": session.status,
        "source": session.label,
        "error": session.error,
        "storage_failed": bool(session.recorder and session.recorder.failed),
        "packets": stats.packets,
        "bytes": stats.bytes,
        "undecodable": analyzer.undecodable,
        "first_ts": stats.first_ts,
        "last_ts": stats.last_ts,
        "rate": rate,
        "series": stats.series.series(
            start, end, growing=session.mode != "pcap" and session.status == "running"
        )
        if stats.packets
        else None,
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
        "alerts": [alert_dict(a) for a in reversed(list(analyzer.alerts.alerts)[-_ALERTS_SHOWN:])],
    }


def alert_dict(alert) -> dict:
    """Same field names as the alerts stored in the database."""
    row = asdict(alert)
    row["number"], row["first_seen"] = row.pop("id"), row.pop("ts")
    del row["key"]  # internal
    return row
