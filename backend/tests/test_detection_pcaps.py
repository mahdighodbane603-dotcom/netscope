"""Every detection from file to alert: a synthetic capture goes through the upload,
the decoder, the detectors and the database, and comes back from the API.

Scapy builds and writes the files, so NetScope is not tested against itself. Each
suspicious pattern has a harmless look-alike that must stay quiet. Nothing here is
ever sent over a network.
"""

import base64
import random
import time

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, wrpcap

START = 1_700_000_000
ROUTER, ROUTER_MAC = "192.168.1.1", "02:00:00:00:00:01"
LAPTOP, LAPTOP_MAC = "192.168.1.10", "02:00:00:00:00:10"
NAS, NAS_MAC = "192.168.1.20", "02:00:00:00:00:20"
STRANGER, STRANGER_MAC = "192.168.1.66", "02:00:00:00:00:66"
SERVER = "203.0.113.5"


def at(ts, packet):
    packet.time = START + ts
    return packet


def lan(src_mac, src, dst_mac, dst):
    return Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst)


def syn(ts, dst, port, src=STRANGER, mac=STRANGER_MAC):
    return at(ts, lan(mac, src, NAS_MAC, dst) / TCP(sport=40000, dport=port, flags="S"))


def handshake(ts, dst, port):
    back = lan(NAS_MAC, dst, STRANGER_MAC, STRANGER) / TCP(sport=port, dport=40000, flags="SA")
    return [syn(ts, dst, port), at(ts + 0.01, back)]


def claim(ts, ip, mac):
    return at(ts, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=mac, psrc=ip, pdst=ip))


def question(ts, name):
    message = DNS(rd=1, qd=DNSQR(qname=name))
    return at(ts, lan(LAPTOP_MAC, LAPTOP, ROUTER_MAC, ROUTER) / UDP(sport=50000) / message)


def answer(ts, name, rcode):
    message = DNS(qr=1, rcode=rcode, qd=DNSQR(qname=name))
    return at(
        ts, lan(ROUTER_MAC, ROUTER, LAPTOP_MAC, LAPTOP) / UDP(sport=53, dport=50000) / message
    )


def download(ts, packets, size=1400):
    """Data from the internet to the laptop, spread over one second."""
    head = lan(ROUTER_MAC, SERVER, LAPTOP_MAC, LAPTOP) / TCP(sport=443, dport=50000, flags="A")
    return [at(ts + n / packets, head / Raw(bytes(size))) for n in range(packets)]


def quiet_home(seconds=100):
    """Three known devices doing ordinary things."""
    frames = []
    for ts in range(0, seconds, 2):
        frames += [
            claim(ts, ROUTER, ROUTER_MAC), claim(ts, LAPTOP, LAPTOP_MAC), claim(ts, NAS, NAS_MAC),
            question(ts, "www.example.com"), answer(ts, "www.example.com", 0),
            *download(ts, 4),
        ]  # fmt: skip
    return frames


def hidden_name(n):
    """How a DNS tunnel looks: data of a file, encoded into names."""
    chunk = random.Random(n).randbytes(24)
    return base64.b32encode(chunk).decode().strip("=").lower() + ".tunnel.example.net"


# name -> (packets after the quiet minutes, titles expected)
CASES = {
    "port scan": (
        lambda: [syn(100 + n / 10, NAS, 20 + n) for n in range(40)],
        [f"Port scan against {NAS}"],
    ),
    "a program trying a few ports": (
        lambda: [syn(100 + n / 10, NAS, 20 + n % 10) for n in range(40)],
        [],
    ),
    "network sweep": (
        lambda: [syn(100 + n / 10, f"192.168.1.{100 + n}", 445) for n in range(30)],
        ["Network sweep on port 445"],
    ),
    "slow port scan over hours": (
        lambda: [syn(100 + n * 700, NAS, 20 + n) for n in range(17)],
        [f"Slow port scan against {NAS}"],
    ),
    "using many services of a server over hours": (
        lambda: [p for n in range(40) for p in handshake(100 + n * 300, NAS, 20 + n)],
        [],
    ),
    "browsing many websites": (
        lambda: [syn(100 + n / 10, f"198.51.100.{n}", 443) for n in range(30)],
        [],
    ),
    "arp spoofing of the router": (
        lambda: [
            claim(100 + n, ROUTER, mac) for n in range(20) for mac in (STRANGER_MAC, ROUTER_MAC)
        ],
        [f"Two devices claim {ROUTER}"],
    ),
    "arp repeats from the owner": (
        lambda: [claim(100 + n / 10, ROUTER, ROUTER_MAC) for n in range(100)],
        [],
    ),
    "dns tunnel": (
        lambda: [question(100 + n / 5, hidden_name(n)) for n in range(60)],
        ["Possible DNS tunnel via example.net"],
    ),
    "many short names": (
        lambda: [question(100 + n / 5, f"img{n}.cdn.example.net") for n in range(60)],
        [],
    ),
    "failed lookups": (
        lambda: [answer(100 + n, f"xk{n * 7919:x}q.example{n}.com", 3) for n in range(30)],
        [f"Many failed lookups from {LAPTOP}"],
    ),
    "one missing name again and again": (
        lambda: [answer(100 + n, "gone.example.com", 3) for n in range(30)],
        [],
    ),
    "traffic spike": (
        lambda: [p for s in range(100, 125) for p in download(s, 900)],
        ["raffic spike"],
    ),
    "short burst": (lambda: download(101, 900), []),
}


def upload(client, content):
    response = client.post("/api/sessions/pcap", params={"name": "synthetic.pcap"}, content=content)
    assert response.status_code == 201, response.text
    session = f"/api/sessions/{response.json()['session_id']}"
    deadline = time.monotonic() + 60
    while (state := client.get(session).json())["status"] == "running":
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert state["status"] == "finished", state
    alerts = client.get(f"{session}/alerts").json()
    return state, alerts["alerts"] if isinstance(alerts, dict) else alerts


@pytest.mark.parametrize("case", CASES)
def test_from_capture_file_to_alert(client, tmp_path, case):
    extra, expected = CASES[case]
    frames = quiet_home() + extra()
    path = tmp_path / "synthetic.pcap"
    wrpcap(str(path), frames)
    state, alerts = upload(client, path.read_bytes())
    assert state["packets"] == len(frames)
    # A stranger that shows up is reported as well, which has its own test.
    titles = [a["title"] for a in alerts if a["kind"] != "new_device"]
    assert len(titles) == len(expected), titles
    for part, title in zip(expected, titles, strict=True):
        assert part in title
    if "router" in case:  # recognised as the router, although a file does not say so
        assert "critical" in {a["severity"] for a in alerts}
    for alert in alerts:
        assert alert["evidence"] and alert["why"] and alert["benign"] and alert["next_steps"]


def test_new_device_from_a_pcapng_file(client, tmp_path):
    path = tmp_path / "synthetic.pcapng"
    writer = PcapNgWriter(str(path))
    for frame in [*quiet_home(), claim(100, STRANGER, STRANGER_MAC)]:
        writer.write(frame)
    writer.close()
    _, alerts = upload(client, path.read_bytes())
    assert [a["kind"] for a in alerts] == ["new_device"]
    assert STRANGER_MAC in alerts[0]["summary"]


def test_own_rule_on_a_capture_file(client, tmp_path):
    rule = {"name": "Nobody uses Telnet", "kind": "port", "value": "23", "severity": "high"}
    assert client.post("/api/rules", json=rule).status_code == 201
    path = tmp_path / "synthetic.pcap"
    wrpcap(str(path), [*quiet_home(), syn(100, NAS, 23, LAPTOP, LAPTOP_MAC)])
    _, alerts = upload(client, path.read_bytes())
    assert ["Nobody uses Telnet" in a["title"] for a in alerts] == [True]
    assert alerts[0]["severity"] == "high"
