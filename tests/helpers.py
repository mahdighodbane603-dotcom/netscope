"""Short constructors for packets. Addresses are private or documentation ranges."""

from __future__ import annotations

from netscope.models import ArpInfo, DnsInfo, Packet

ROUTER_MAC, LAPTOP_MAC, ATTACKER_MAC = (
    "02:00:00:00:00:01",
    "02:00:00:00:00:10",
    "02:00:00:00:00:66",
)
ROUTER, LAPTOP, ATTACKER = "192.168.1.1", "192.168.1.10", "192.168.1.66"
INTERNET = "203.0.113.5"


def run(detector, packets) -> list:
    return [alert for packet in packets for alert in detector.inspect(packet)]


def syn(ts, src=ATTACKER, dst=LAPTOP, port=80, *, ack=False) -> Packet:
    return Packet(
        ts=ts, length=60, src_mac=ATTACKER_MAC, dst_mac=LAPTOP_MAC, src_ip=src, dst_ip=dst,
        transport="tcp", src_port=40000, dst_port=port, syn=True, ack=ack,
    )  # fmt: skip


def data(ts, size, src=INTERNET, dst=LAPTOP) -> Packet:
    return Packet(
        ts=ts, length=size, src_mac=ROUTER_MAC, dst_mac=LAPTOP_MAC, src_ip=src, dst_ip=dst,
        transport="tcp", src_port=443, dst_port=50000, ack=True,
    )  # fmt: skip


def arp(ts, ip, mac, *, frame_mac=None, reply=True) -> Packet:
    return Packet(
        ts=ts, length=60, src_mac=frame_mac or mac, dst_mac="ff:ff:ff:ff:ff:ff",
        transport="arp", arp=ArpInfo(reply, mac, ip, ip),
    )  # fmt: skip


def dns(ts, name, *, client=LAPTOP, response=False, rcode=0, port=53) -> Packet:
    src, dst = (ROUTER, client) if response else (client, ROUTER)
    return Packet(
        ts=ts, length=80, src_mac=LAPTOP_MAC, src_ip=src, dst_ip=dst, transport="udp",
        src_port=port if response else 50000, dst_port=50000 if response else port,
        dns=DnsInfo(response, name, "A", rcode),
    )  # fmt: skip
