"""A made-up home network that never sleeps.

Demo mode produces real Ethernet frames, not ready-made statistics, so
everything on screen went through the same decoder and detectors as live
traffic. Nothing is sent anywhere: the frames only exist in memory.

All identities are fictional. "Internet" hosts use address ranges reserved for
documentation (RFC 5737) and domains end in the reserved name `.example`.
Manufacturer prefixes are real so vendor lookup works; the rest is invented.

The story repeats every ten minutes: an unknown gadget joins, scans the NAS,
impersonates the router, smuggles data out through DNS and finally uploads a
large amount of data. Halfway to the next round, a TV starts looking up domains
that do not exist.
"""

from __future__ import annotations

import math
import random
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from netscope.models import RawFrame

CYCLE = 600  # seconds between repetitions of the story
JOIN, SCAN, SPOOF, TUNNEL, UPLOAD, FAILED_LOOKUPS = 130, 210, 290, 380, 480, 30

_BROADCAST = "ff:ff:ff:ff:ff:ff"
_MTU = 1514


@dataclass(frozen=True)
class Host:
    ip: str
    mac: str
    name: str


ROUTER = Host("10.20.30.1", "a0:40:a0:00:00:01", "home-router")
LAPTOP = Host("10.20.30.11", "8c:c6:81:00:00:11", "alex-laptop")
PHONE = Host("10.20.30.12", "d2:00:00:00:00:12", "alex-phone")
TV = Host("10.20.30.13", "8c:79:f5:00:00:13", "living-room-tv")
NAS = Host("10.20.30.14", "00:11:32:00:00:14", "family-nas")
PRINTER = Host("10.20.30.15", "3c:d9:2b:00:00:15", "office-printer")
SPEAKER = Host("10.20.30.16", "5c:aa:fd:00:00:16", "kitchen-speaker")
THERMOSTAT = Host("10.20.30.17", "18:b4:30:00:00:17", "hallway-thermostat")
PI = Host("10.20.30.18", "b8:27:eb:00:00:18", "garden-pi")
HOME = [ROUTER, LAPTOP, PHONE, TV, NAS, PRINTER, SPEAKER, THERMOSTAT, PI]

STREAMING, VIDEO_CALL, MUSIC = "203.0.113.20", "198.51.100.44", "203.0.113.77"
DROP_SERVER = "198.51.100.200"
WEBSITES = [f"192.0.2.{n}" for n in range(10, 60)]
_SITES = {
    LAPTOP: ["www.newsdaily.example", "mail.postbox.example", "docs.workspace.example",
             "code.devhub.example", "cdn.fastfiles.example", "api.weather.example"],
    PHONE: ["chat.messenger.example", "photos.cloudbox.example", "maps.wayfinder.example",
            "api.weather.example", "www.newsdaily.example"],
    TV: ["api.streamflix.example", "img.streamflix.example", "ads.tvpartner.example"],
    SPEAKER: ["api.tunecast.example", "cdn.tunecast.example"],
    THERMOSTAT: ["telemetry.homewarm.example"],
    PI: ["time.pool.example", "updates.gardenos.example"],
    NAS: ["updates.nasvendor.example", "time.pool.example"],
}  # fmt: skip


def intruder(round_number: int) -> Host:
    n = round_number % 100
    return Host(f"10.20.30.{100 + n}", f"24:0a:c4:00:01:{n:02x}", "ESP-DEMO")


@lru_cache(maxsize=4096)
def _headers(src: Host, dst_ip: str, dst_mac: str, sport: int, dport: int, proto: str) -> bytes:
    transport = (
        UDP(sport=sport, dport=dport)
        if proto == "udp"
        else TCP(sport=sport, dport=dport, flags=proto)
    )
    return bytes(Ether(src=src.mac, dst=dst_mac) / IP(src=src.ip, dst=dst_ip) / transport)


def _remote(ip: str) -> Host:
    """Internet hosts arrive with the router's MAC, as on a real network."""
    return Host(ip, ROUTER.mac, "")


class DemoNetwork:
    def __init__(self, start: float, seed: int = 7, incidents: bool = True) -> None:
        self._start = start
        self._rng = random.Random(seed)
        self._incidents = incidents

    def seconds(self) -> Iterator[list[RawFrame]]:
        """One list of frames per simulated second, in time order, forever."""
        second = 0
        while True:
            self._ts = self._start + second
            self._frames: list[RawFrame] = []
            self._everyday_traffic(second)
            if self._incidents:
                self._story(second)
            self._frames.sort(key=lambda f: f.ts)
            yield self._frames
            second += 1

    # -- frame helpers ---------------------------------------------------------

    def _emit(self, data: bytes, size: int | None = None, at: float | None = None) -> None:
        ts = self._ts + (self._rng.random() if at is None else at) * 0.999
        self._frames.append(RawFrame(ts, data, max(size or 0, len(data))))

    def _transfer(
        self, src: Host, dst: Host, size: float, sport: int, dport: int, proto="tcp"
    ) -> None:
        """Bulk data. Like a real capture with segmentation offload, one record
        can stand for several full-size segments."""
        flags = "udp" if proto == "udp" else "A"
        header = _headers(src, dst.ip, dst.mac, sport, dport, flags)
        chunk = _MTU * 8
        while size > 0:
            self._emit(header, int(max(min(size, chunk), 60)))
            size -= chunk
        self._emit(_headers(dst, src.ip, src.mac, dport, sport, flags), 66)

    def _lookup(self, client: Host, name: str, qtype="A", rcode=0, at=None) -> None:
        at = self._rng.random() * 0.9 if at is None else at
        sport, question = self._rng.randint(20000, 60000), DNSQR(qname=name, qtype=qtype)
        ask = Ether(src=client.mac, dst=ROUTER.mac) / IP(src=client.ip, dst=ROUTER.ip)
        answer = Ether(src=ROUTER.mac, dst=client.mac) / IP(src=ROUTER.ip, dst=client.ip)
        self._emit(bytes(ask / UDP(sport=sport, dport=53) / DNS(qd=question)), at=at)
        self._emit(
            bytes(answer / UDP(sport=53, dport=sport) / DNS(qr=1, rcode=rcode, qd=question)),
            size=120,
            at=at + 0.02,
        )

    def _arp(self, owner_ip: str, mac: str, target: Host, at: float | None = None) -> None:
        frame = Ether(src=mac, dst=target.mac) / ARP(
            op=2, hwsrc=mac, psrc=owner_ip, hwdst=target.mac, pdst=target.ip
        )
        self._emit(bytes(frame), 60, at)

    def _join(self, host: Host, at: float) -> None:
        request = (
            Ether(src=host.mac, dst=_BROADCAST)
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1)
            / DHCP(options=[("message-type", "request"), ("hostname", host.name.encode()), "end"])
        )
        self._emit(bytes(request), at=at)
        self._arp(host.ip, host.mac, ROUTER, at + 0.05)

    # -- normal life -----------------------------------------------------------

    def _everyday_traffic(self, second: int) -> None:
        rng = self._rng
        if second < len(HOME) * 2 and second % 2 == 0:
            self._join(HOME[second // 2], 0.1)
        for i, host in enumerate(HOME):
            if (second + i * 3) % 30 == 0:
                self._arp(host.ip, host.mac, LAPTOP if host is ROUTER else ROUTER)

        def wave(period: float, phase: float = 0) -> float:
            return 0.5 + 0.5 * math.sin(second / period + phase)

        def browse(host: Host, rate: float) -> None:
            site = _remote(rng.choice(WEBSITES))
            port = rng.randint(49152, 49252)
            self._emit(_headers(host, site.ip, site.mac, port, 443, "S"), 74)
            self._emit(_headers(site, host.ip, host.mac, 443, port, "SA"), 74)
            self._transfer(host, site, rate * 0.08, port, 443)
            self._transfer(site, host, rate, 443, port, rng.choice(["tcp", "tcp", "udp"]))

        # Video arrives in chunks every few seconds, the way players buffer it.
        if second % 4 == 0:
            self._transfer(_remote(STREAMING), TV, 700_000 + 250_000 * wave(40), 443, 50100, "udp")
        if second % 420 > 150:
            call = _remote(VIDEO_CALL)
            self._transfer(call, LAPTOP, 90_000 + 30_000 * rng.random(), 3478, 50200, "udp")
            self._transfer(LAPTOP, call, 70_000 + 20_000 * rng.random(), 50200, 3478, "udp")
        if rng.random() < 0.35 + 0.3 * wave(55):
            browse(LAPTOP, rng.expovariate(1 / 110_000))
        if rng.random() < 0.25 + 0.2 * wave(35, 2):
            browse(PHONE, rng.expovariate(1 / 70_000))
        self._transfer(_remote(MUSIC), SPEAKER, 24_000, 443, 50300)
        if second % 200 < 45:
            self._transfer(LAPTOP, NAS, 120_000 * rng.random(), 50400, 445)
        if second % 60 == 7:
            self._transfer(THERMOSTAT, _remote(WEBSITES[0]), 900, 50500, 443)
        if second % 90 == 11:
            self._transfer(LAPTOP, PRINTER, 40_000, 50600, 80)
        if second % 64 == 3:
            host = rng.choice([PI, NAS])
            self._emit(_headers(host, WEBSITES[1], ROUTER.mac, 123, 123, "udp"), 90)

        for host, names in _SITES.items():
            chatty = {LAPTOP: 0.5, PHONE: 0.35, TV: 0.12}.get(host, 0.03)
            if rng.random() < chatty:
                self._lookup(host, rng.choice(names), rng.choice(["A", "A", "AAAA", "HTTPS"]))
        if rng.random() < 0.01:
            self._lookup(LAPTOP, f"typo{rng.randint(1, 99)}.example", rcode=3)

    # -- incidents -------------------------------------------------------------

    def _story(self, second: int) -> None:
        rng = self._rng
        round_number, t = divmod(second, CYCLE)
        guest = intruder(round_number)

        if t == JOIN:
            self._join(guest, 0.2)
        if t >= JOIN and t % 20 == 0:
            self._lookup(guest, "pool.iot-cloud.example")

        if SCAN <= t < SCAN + 12:
            for i in range(12):
                port = 20 + (t - SCAN) * 12 + i
                at = i / 13
                self._emit(_headers(guest, NAS.ip, NAS.mac, 41000, port, "S"), 60, at)
                reply = "SA" if port in (22, 80, 139) else "RA"
                self._emit(_headers(NAS, guest.ip, guest.mac, port, 41000, reply), 60, at + 0.01)

        if SPOOF <= t < SPOOF + 40 and t % 2 == 0:
            self._arp(ROUTER.ip, guest.mac, LAPTOP)
        if SPOOF <= t < SPOOF + 40 and t % 10 == 5:
            self._arp(ROUTER.ip, ROUTER.mac, LAPTOP)

        if TUNNEL <= t < TUNNEL + 45:
            for _ in range(2):
                secret = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=44))
                self._lookup(guest, f"{secret}.sync.data-relay.example", "TXT")

        if UPLOAD <= t < UPLOAD + 28:
            self._transfer(guest, _remote(DROP_SERVER), 2_600_000, 50700, 443)

        # The first few minutes are the calm before the story, except on repeats.
        if round_number and FAILED_LOOKUPS <= t < FAILED_LOOKUPS + 14:
            for _ in range(2):
                name = "".join(rng.choices("bcdfghjklmnpqrstvwxz", k=rng.randint(9, 14)))
                self._lookup(TV, f"{name}.example", rcode=3)
