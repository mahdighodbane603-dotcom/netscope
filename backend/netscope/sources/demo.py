"""A made-up home network that never sleeps.

Demo mode produces real Ethernet frames, not ready-made statistics, so
everything on screen went through the same decoder and detectors as live
traffic. Nothing is sent anywhere: the frames only exist in memory.

All identities are fictional. "Internet" hosts use address ranges reserved for
documentation (RFC 5737) and domains end in the reserved name `.example`.
Manufacturer prefixes are real so vendor lookup works; the rest is invented.

The story repeats every ten minutes: an unknown gadget joins, scans the NAS,
impersonates the router, smuggles data out through DNS and finally uploads a
large amount of data. In between, the thermostat does something it never did
before: it opens a remote shell on a server on the internet. Halfway to the next
round, a TV starts looking up domains that do not exist.
"""

from __future__ import annotations

import math
import random
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from netscope.models import RawFrame

CYCLE = 600  # seconds between repetitions of the story
JOIN, SCAN, SPOOF, TUNNEL, SHELL, UPLOAD = 130, 210, 290, 380, 440, 480
FAILED_LOOKUPS = 30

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
DROP_SERVER, SHELL_SERVER = "198.51.100.200", "203.0.113.99"
PRIVATE_DNS = "192.0.2.80"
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
_ADDRESSES = {
    name: WEBSITES[number]
    for number, name in enumerate(sorted({name for names in _SITES.values() for name in names}))
}
# Documentation addresses belong to no country, so the demo map is made up as well.
_COUNTRIES = ("US", "DE", "NL", "IE", "FR", "GB", "SE", "JP", "BR", "CA", "IN", "AU", "SG", "ZA")
DEMO_PLACES = {
    STREAMING: "US", VIDEO_CALL: "NL", MUSIC: "SE", DROP_SERVER: "CA", SHELL_SERVER: "SG",
    PRIVATE_DNS: "CH",
    **{ip: _COUNTRIES[number % len(_COUNTRIES)] for number, ip in enumerate(WEBSITES)},
}  # fmt: skip

# What "earlier sessions" say about each device: busy hours, bytes in five minutes, services.
_HABITS = {
    LAPTOP: (range(8, 23), 45e6, ("HTTPS", "QUIC", "SMB", "HTTP", "STUN/TURN", "DNS")),
    PHONE: (range(7, 24), 9e6, ("HTTPS", "QUIC", "DNS over TLS", "DNS")),
    TV: (range(17, 24), 60e6, ("HTTPS", "QUIC", "DNS")),
    NAS: (range(0, 24), 6e6, ("HTTPS", "NTP", "DNS")),
    PRINTER: (range(8, 19), 2e5, ("DNS",)),
    SPEAKER: (range(7, 22), 7e6, ("HTTPS", "DNS")),
    THERMOSTAT: (range(0, 24), 2e4, ("HTTPS", "DNS")),
    PI: (range(0, 24), 1e4, ("NTP", "DNS")),
}
_HISTORY_DAYS, _STEP = 14, 300


def invented_history(now: float) -> tuple[list[dict], list[dict]]:
    """Two weeks of made-up activity, in the shape of the stored one, so the demo
    can show what NetScope learns over time."""
    return _invent(int(now) // 3600 * 3600)


@lru_cache(maxsize=1)
def _invent(end: int) -> tuple[list[dict], list[dict]]:
    rng, rows = random.Random(11), []
    steps = range(end - _HISTORY_DAYS * 86_400, end, _STEP)
    for number, start in enumerate(steps):
        hour = datetime.fromtimestamp(start).hour
        for position, (host, (hours, amount, _)) in enumerate(_HABITS.items()):
            # Now and then something happens at any hour, as in every real home.
            if (hour in hours and rng.random() < 0.8) or (number + position) % 25 == 0:
                size = int(amount * rng.uniform(0.4, 1.3) * (1 if hour in hours else 0.1))
                rows.append({"mac": host.mac, "start": start, "bytes": size})
    services = [
        {"mac": host.mac, "service": service}
        for host, (_, _, names) in _HABITS.items()
        for service in (*names, "DHCP")
    ]
    return rows, services


def client_hello(name: str) -> bytes:
    """The start of a TLS connection, with the server name in readable form."""
    host = name.encode()
    entry = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    extensions = struct.pack("!HH", 0, len(entry)) + entry
    body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0"
    return _handshake(1, body + struct.pack("!H", len(extensions)) + extensions)


def server_hello(version: int) -> bytes:
    legacy = min(version, 0x0303)  # TLS 1.3 calls itself 1.2 and tells the truth further down
    body = struct.pack("!H", legacy) + bytes(32) + b"\0" + b"\x13\x01" + b"\0"
    if version > 0x0303:
        body += struct.pack("!HHHH", 6, 43, 2, version)
    return _handshake(2, body)


def _handshake(kind: int, body: bytes) -> bytes:
    message = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(message)) + message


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


def _with_length(frame: bytes) -> bytes:
    """Corrects the length in the IP header after bytes were added."""
    return frame[:16] + struct.pack("!H", len(frame) - 14) + frame[18:]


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
        found = []
        if qtype == "A" and name in _ADDRESSES:
            found = DNSRR(rrname=name, rdata=_ADDRESSES[name], ttl=300)
        reply = DNS(qr=1, rcode=rcode, qd=question, an=found)
        self._emit(
            bytes(answer / UDP(sport=53, dport=sport) / reply),
            size=120,
            at=at + 0.02,
        )

    def _open_tls(
        self, client: Host, server: Host, sport: int, name: str, version=0x0304, dport=443
    ) -> None:
        """Handshake up to the point where everything becomes unreadable."""
        at = self._rng.random() * 0.5
        self._emit(_headers(client, server.ip, server.mac, sport, dport, "S"), 74, at)
        self._emit(_headers(server, client.ip, client.mac, dport, sport, "SA"), 74, at + 0.01)
        hello = _headers(client, server.ip, server.mac, sport, dport, "PA") + client_hello(name)
        self._emit(_with_length(hello), at=at + 0.02)
        reply = _headers(server, client.ip, client.mac, dport, sport, "PA") + server_hello(version)
        self._emit(_with_length(reply), at=at + 0.03)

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
            name = rng.choice(_SITES[host])
            site, port = _remote(_ADDRESSES[name]), rng.randint(49152, 49252)
            proto = rng.choice(["tcp", "tcp", "udp"])
            if proto == "tcp":
                self._open_tls(host, site, port, name)
            self._transfer(host, site, rate * 0.08, port, 443, proto)
            self._transfer(site, host, rate, 443, port, proto)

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
            name = "telemetry.homewarm.example"
            self._open_tls(THERMOSTAT, _remote(_ADDRESSES[name]), 50500, name, 0x0303)
            self._transfer(THERMOSTAT, _remote(_ADDRESSES[name]), 900, 50500, 443)
        if second % 120 == 40:  # an old box that never got an update
            name = "updates.nasvendor.example"
            self._open_tls(NAS, _remote(_ADDRESSES[name]), 50520, name, 0x0301)
        if second % 45 == 21:
            self._open_tls(PHONE, _remote(PRIVATE_DNS), 50530, "dns.private.example", dport=853)
            self._transfer(_remote(PRIVATE_DNS), PHONE, 4_000, 853, 50530)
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

        if SHELL <= t < SHELL + 6:
            server = _remote(SHELL_SERVER)
            if t == SHELL:
                self._emit(_headers(THERMOSTAT, server.ip, server.mac, 50510, 22, "S"), 74, 0)
            self._transfer(THERMOSTAT, server, 2_000, 50510, 22)
            self._transfer(server, THERMOSTAT, 6_000, 22, 50510)

        if UPLOAD <= t < UPLOAD + 28:
            self._transfer(guest, _remote(DROP_SERVER), 2_600_000, 50700, 443)

        # The first few minutes are the calm before the story, except on repeats.
        if round_number and FAILED_LOOKUPS <= t < FAILED_LOOKUPS + 14:
            for _ in range(2):
                name = "".join(rng.choices("bcdfghjklmnpqrstvwxz", k=rng.randint(9, 14)))
                self._lookup(TV, f"{name}.example", rcode=3)
