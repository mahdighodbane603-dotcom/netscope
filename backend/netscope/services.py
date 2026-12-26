"""Names for traffic: services by port, and what is known about their encryption."""

from __future__ import annotations

from netscope.models import Packet

_TCP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    139: "SMB", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTP", 554: "RTSP",
    587: "SMTP", 631: "Printing", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 1883: "MQTT",
    3389: "RDP", 5900: "VNC", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTT over TLS",
    9100: "Printing",
}  # fmt: skip
_UDP = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 443: "QUIC",
    546: "DHCP", 547: "DHCP", 853: "DNS over QUIC", 1194: "OpenVPN", 1900: "SSDP",
    3478: "STUN/TURN", 5353: "mDNS", 5355: "LLMNR", 51820: "WireGuard",
}  # fmt: skip

# Services that send everything readable, with the reason why that matters.
UNENCRYPTED = {
    "HTTP": "Anyone on the way can read and change these pages. Common for printers and "
    "routers on the local network, but a password typed there is readable.",
    "FTP": "File transfers including the password are readable.",
    "Telnet": "Remote control including the password is readable. SSH replaces it.",
    "MQTT": "Messages of smart-home devices are readable.",
    "RTSP": "Camera pictures may be readable.",
    "VNC": "Remote screens are often readable.",
}

# Public resolvers that answer DNS inside HTTPS. The address alone is a strong
# hint: they offer hardly anything else on port 443.
RESOLVERS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "1.1.1.2": "Cloudflare",
    "1.0.0.2": "Cloudflare", "1.1.1.3": "Cloudflare", "1.0.0.3": "Cloudflare",
    "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "2620:fe::fe": "Quad9", "2620:fe::9": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
}  # fmt: skip
_RESOLVER_NAMES = {
    "cloudflare-dns.com": "Cloudflare", "one.one.one.one": "Cloudflare", "dns.google": "Google",
    "dns.quad9.net": "Quad9", "doh.opendns.com": "OpenDNS", "dns.nextdns.io": "NextDNS",
    "dns.adguard-dns.com": "AdGuard", "dns.adguard.com": "AdGuard", "doh.dns.sb": "DNS.SB",
    "doh.cleanbrowsing.org": "CleanBrowsing", "dns.mullvad.net": "Mullvad",
}  # fmt: skip


def service_of(packet: Packet) -> str:
    """Names the protocol from its port. A guess: ports are only a convention."""
    if packet.transport in ("tcp", "udp"):
        table = _TCP if packet.transport == "tcp" else _UDP
        name = table.get(packet.dst_port) or table.get(packet.src_port)
        if name in ("HTTPS", "QUIC") and (packet.dst_ip in RESOLVERS or packet.src_ip in RESOLVERS):
            return "DNS over HTTPS"
        return name or f"Other {packet.transport.upper()}"
    return {"icmp": "ICMP", "arp": "ARP", "igmp": "IGMP"}.get(packet.transport, "Other")


def detailed_service(packet: Packet, port: int) -> str:
    """Like `service_of`, but tells unknown services apart by their port."""
    name = packet.service or service_of(packet)
    if name.startswith("Other ") and 0 < port < 49152:
        return f"port {port}/{packet.transport}"
    return name


def dns_provider(address: str, name: str = "") -> str:
    """Who runs an encrypted DNS service, or empty if it is not a known one."""
    if address in RESOLVERS:
        return RESOLVERS[address]
    for known, provider in _RESOLVER_NAMES.items():
        if name == known or name.endswith("." + known):
            return provider
    return ""


def sent_by_client(packet: Packet) -> bool:
    """Whoever opened the connection is the client. Without having seen the
    start, assume the side with the lower port number is the server."""
    if packet.syn:
        return not packet.ack
    if packet.src_port != packet.dst_port:
        return packet.src_port > packet.dst_port
    return packet.src_ip <= packet.dst_ip  # no ports (ping): any fixed order will do
