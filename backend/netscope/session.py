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
from netscope.activity import Baseline, learn
from netscope.analyzer import Analyzer
from netscope.db import Repository
from netscope.health import assess
from netscope.insights import baseline_dict
from netscope.models import RawFrame
from netscope.netutil import is_local
from netscope.packets import CaptureStore, PacketWriter
from netscope.recorder import REAL_MODES, Recorder
from netscope.sources import live
from netscope.sources.demo import CYCLE, DemoNetwork, invented_history
from netscope.sources.pcap import PcapError, read_pcap
from netscope.wireshark import Wireshark, WiresharkError

log = logging.getLogger(__name__)

Batches = Iterator[list[RawFrame]]
Source = Callable[["Session"], Batches]
_ALERTS_SHOWN = 200
_LEARN_DAYS = 28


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
        settle: Callable[[Session, str], None] | None = None,
    ) -> None:
        """`settle` runs before the session counts as over, `cleanup` after that."""
        self.id = 0
        self.mode, self.label = mode, label
        self.analyzer = analyzer
        self.recorder: Recorder | None = None
        self.packets: PacketWriter | None = None  # only if the user wants to keep packets
        self.lock = Lock()
        self.status = "running" if source else "ready"
        self.error = ""
        self._stop = Event()
        self._source, self._cleanup, self._settle = source, cleanup, settle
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
        status = "error"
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
            status = "stopped" if self._stop.is_set() else "finished"
        except (PcapError, live.CaptureError) as error:
            self.error = str(error)
        except Exception:
            log.exception("The %s session failed", self.mode)
            self.error = "Something went wrong while analysing. See the terminal for details."
        finally:
            if self.packets:
                self.packets.close()
            if self._settle:
                self._settle(self, status)
            self.save()
            self.status = status  # only now, because everything can be read from here on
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
            lambda: Session("demo", "Synthetic home network", self._analyzer("demo"), source),
            keep_packets,
        )

    def start_pcap(self, path: Path, name: str, keep_packets: bool = False) -> int:
        """Takes ownership of `path`: it is kept or deleted once it has been read."""

        def source(session: Session) -> Batches:
            frames = read_pcap(path)
            while batch := list(islice(frames, 1000)):
                yield batch
                time.sleep(0)  # let the dashboard read progress in between

        def settle(session: Session, status: str) -> None:
            if keep_packets and status != "error":
                try:
                    self._captures.adopt(session.id, path)
                except OSError:
                    log.exception("Could not keep the packets")

        def cleanup(session: Session) -> None:
            if session.status == "finished":  # can take a while with a large file
                self._save_protocols(session.id, self._captures.path(session.id) or path)
            path.unlink(missing_ok=True)

        return self._switch(
            lambda: Session(
                "pcap", name, self._analyzer("pcap", keep_all=True), source, cleanup, settle
            )
        )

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

    def _analyzer(self, mode: str, **options) -> Analyzer:
        """With everything the user set up and NetScope learned before."""
        rows, services = self._history(mode)
        return Analyzer(
            rules=self._repository.rules(),
            mutes=self._repository.mutes_for(mode == "demo"),
            baselines=learn(rows, services),
            **options,
        )

    def _history(self, mode: str) -> tuple[list[dict], list[dict]]:
        """What earlier sessions recorded. A capture file has no past."""
        if mode == "demo":
            return invented_history(time.time())
        if mode in REAL_MODES:
            return self._repository.learned_activity(time.time() - _LEARN_DAYS * 86_400)
        return [], []

    def learn_again(self) -> None:
        """Called now and then, so a capture that runs for weeks keeps learning."""
        session = self.session
        if session and session.mode == "live" and session.status == "running":
            baselines = learn(*self._history("live"))
            with session.lock:
                session.analyzer.behaviour.load(baselines)

    def _real_network_analyzer(self) -> Analyzer:
        known = self._repository.known_devices()
        analyzer = self._analyzer(
            "live",
            known_macs=known,
            gateway_ip=live.default_gateway(),
            own_macs=frozenset(mac for mac, _ in discovery.own_addresses().values() if mac),
        )
        analyzer.devices.remembered = known
        return analyzer

    # -- changes made by the user ------------------------------------------------

    def change_device(self, mac: str, changes: dict) -> bool:
        """`changes` can hold a label and whether the device is trusted."""
        session = self.session
        known = self._repository.known_devices().get(mac)
        if known:
            for field, value in changes.items():
                setattr(known, field, value)
            self._repository.save_devices([known])
        device = None
        if session:
            with session.lock:
                device = session.analyzer.devices.devices.get(mac)
                if device:
                    for field, value in changes.items():
                        setattr(device, field, value)
            if device:
                session.save()
        return bool(known or device)

    def _alert_origin(self, session_id: int, number: int) -> dict | None:
        session = self.session
        if session and session.id == session_id:
            session.save()  # the alert may be too new to be stored
        return self._repository.alert_origin(session_id, number)

    def judge_alert(
        self, session_id: int, number: int, *, reviewed: bool | None, false_alarm: bool | None
    ) -> bool:
        """A false alarm counts as reviewed, and the same activity stays quiet from now on."""
        origin = self._alert_origin(session_id, number)
        if origin is None:
            return False
        verdict = origin["verdict"]
        if false_alarm is not None:
            verdict, reviewed = "false_alarm" if false_alarm else "", false_alarm
            if false_alarm and origin["key"]:
                self._mute(origin, origin["key"], None)
            elif origin["key"]:
                self.unmute(key=origin["key"], demo=origin["mode"] == "demo")
        if reviewed is None:
            reviewed = bool(origin["reviewed"])
        session = self.session
        if session and session.id == session_id:
            with session.lock:
                alert = session.analyzer.alerts.get(number)
                if alert:
                    alert.reviewed, alert.verdict = reviewed, verdict
        return self._repository.judge_alert(session_id, number, reviewed, verdict)

    def mute_alert(self, session_id: int, number: int, hours: int | None, whole_kind: bool) -> bool:
        origin = self._alert_origin(session_id, number)
        if origin is None:
            return False
        if not whole_kind and not origin["key"]:
            raise SessionBusyError("This alert comes from an older version. Mute its kind instead.")
        until = time.time() + hours * 3600 if hours else None
        self._mute(origin, f"kind:{origin['kind']}" if whole_kind else origin["key"], until)
        return True

    def _mute(self, origin: dict, key: str, until: float | None) -> None:
        self._repository.add_mute(key, origin["mode"] == "demo", origin["title"], until)
        self._apply_mutes()

    def unmute(self, **which) -> bool:
        removed = self._repository.remove_mute(**which)
        self._apply_mutes()
        return removed

    def _apply_mutes(self) -> None:
        session = self.session
        if session:
            mutes = self._repository.mutes_for(session.mode == "demo")
            with session.lock:
                session.analyzer.alerts.change_mutes(mutes)

    def apply_rules(self) -> None:
        """Changed rules also count for the capture that is running."""
        session, rules = self.session, self._repository.rules()
        if session:
            with session.lock:
                session.analyzer.rules.load(rules)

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

    def device_profile(self, stored: dict, mac: str) -> dict | None:
        """Everything about one device in one session, and what is normal for it."""
        session, repository = self.session, self._repository
        if session and session.id == stored["id"]:
            session.save()
        device = repository.session_device(stored["id"], mac)
        if device is None:
            return None
        rows, services = self._history(stored["mode"])
        baseline: Baseline | None = learn(rows, services).get(mac)
        hours: dict[int, int] = {}
        for row in rows:
            if row["mac"] == mac:
                hour = row["start"] // 3600 * 3600
                hours[hour] = hours.get(hour, 0) + row["bytes"]
        return {
            "device": device,
            "activity": repository.device_activity(stored["id"], mac),
            "services": repository.device_services(stored["id"], mac),
            "connections": repository.device_connections(stored["id"], device["ips"], 10),
            "lookups": repository.device_names(stored["id"], device["ips"], 10),
            "baseline": baseline_dict(baseline),
            "hours": [{"start": start, "bytes": size} for start, size in sorted(hours.items())],
            "history": {"demo": "invented", "pcap": "none"}.get(stored["mode"], "real"),
        }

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
    devices = [asdict(d) for d in registry.devices.values()]
    alerts = [alert_dict(a) for a in reversed(analyzer.alerts.alerts)]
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
            for ip, size in stats.busiest_hosts(10)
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
        "devices": devices,
        "alerts": alerts[:_ALERTS_SHOWN],
        "health": assess(
            packets=stats.packets,
            alerts=alerts,
            devices=devices,
            services=stats.in_use,
            tls_versions=stats.tls_versions,
            dns_queries=stats.dns_queries,
            dns_failures=stats.dns_failures,
        ),
    }


def alert_dict(alert) -> dict:
    """Same field names as the alerts stored in the database."""
    row = asdict(alert)
    row["number"], row["first_seen"] = row.pop("id"), row.pop("ts")
    del row["key"]  # internal
    return row
