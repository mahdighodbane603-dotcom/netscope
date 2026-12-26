"""Two DNS patterns: data hidden in names, and many lookups that fail."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable

from netscope.config import Thresholds
from netscope.detectors.window import WindowedGroups
from netscope.models import Alert, Evidence, Packet, Severity

# Enough of the public suffix list to avoid treating "co.uk" as one owner.
_SECOND_LEVEL = {"ac", "co", "com", "edu", "gob", "gouv", "gov", "net", "or", "org"}
_LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain")


def registered_domain(name: str) -> str:
    """'a.b.example.co.uk' -> 'example.co.uk' (approximation, see LEARN.md)."""
    labels = name.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def entropy(text: str) -> float:
    """Shannon entropy in bits per character: how unpredictable the text is."""
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


class SuspiciousDnsDetector:
    def __init__(self, thresholds: Thresholds) -> None:
        self._t = thresholds
        self._long_names = WindowedGroups(thresholds.dns_window)  # (client, domain) -> names
        self._failures = WindowedGroups(thresholds.dns_window)  # client -> failed domains

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        dns = packet.dns
        if dns is None or 5353 in (packet.src_port, packet.dst_port):
            return
        if "." not in dns.name or dns.name.endswith(_LOCAL_SUFFIXES):
            return
        if dns.is_nxdomain:
            yield from self._check_failures(packet)
        elif not dns.is_response:
            yield from self._check_tunnel(packet)

    def _check_tunnel(self, packet: Packet) -> Iterable[Alert]:
        name, client = packet.dns.name, packet.src_ip
        domain = registered_domain(name)
        hidden = name[: -len(domain)].replace(".", "")
        if len(hidden) < self._t.tunnel_label_length or entropy(hidden) < self._t.tunnel_entropy:
            return
        names = self._long_names.add((client, domain), hidden, packet.ts)
        if len(names) < self._t.tunnel_unique_names:
            return
        samples = names.items()
        average_length = sum(map(len, samples)) / len(samples)
        average_entropy = sum(map(entropy, samples)) / len(samples)
        yield Alert(
            kind="suspicious_dns",
            key=f"dns_tunnel:{client}:{domain}",
            severity=Severity.HIGH,
            title=f"Possible DNS tunnel via {domain}",
            summary=f"{client} looked up {len(samples)} different long, random-looking names "
            f"under {domain} within {self._t.dns_window:.0f} seconds.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct long names",
                    str(len(samples)),
                    f"{self._t.tunnel_unique_names} in {self._t.dns_window:.0f} s",
                ),
                Evidence(
                    "Average length before the domain",
                    f"{average_length:.0f} characters",
                    f"{self._t.tunnel_label_length} characters",
                ),
                Evidence(
                    "Randomness (entropy)",
                    f"{average_entropy:.1f} bits/char",
                    f"{self._t.tunnel_entropy} bits/char",
                ),
                Evidence("Example", _shorten(name)),
            ],
            why="DNS is allowed through almost every firewall. Malware can hide stolen data in "
            "the names it looks up, and the owner of the domain reads it on the other side.",
            benign=[
                "Antivirus and spam filters that look up file or sender hashes over DNS",
                "Some content networks and trackers that use generated names",
            ],
            next_steps=[
                f"Search for {domain}: does it belong to a product you use?",
                f"Find the program on {client} that is making these lookups.",
                "If you cannot explain it, disconnect the device and block the domain.",
            ],
        )

    def _check_failures(self, packet: Packet) -> Iterable[Alert]:
        client = packet.dst_ip  # this is the answer travelling back to the client
        domain = registered_domain(packet.dns.name)
        domains = self._failures.add(client, domain, packet.ts)
        if len(domains) < self._t.nxdomain_unique:
            return
        names = domains.items()
        yield Alert(
            kind="suspicious_dns",
            key=f"dns_nxdomain:{client}",
            severity=Severity.MEDIUM,
            title=f"Many failed lookups from {client}",
            summary=f"{client} asked for {len(names)} different domains that do not exist "
            f"within {self._t.dns_window:.0f} seconds.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct domains not found",
                    str(len(names)),
                    f"{self._t.nxdomain_unique} in {self._t.dns_window:.0f} s",
                ),
                Evidence("Examples", ", ".join(_shorten(n) for n in names[-3:])),
            ],
            why="Some malware generates hundreds of random domain names a day and tries them "
            "until one answers, so that blocking a single address does not stop it.",
            benign=[
                "A browser testing whether the network hijacks failed lookups",
                "A misconfigured program or a list of dead links",
            ],
            next_steps=[
                "Look at the example names: do they look random, or like typing mistakes?",
                f"If they look random, scan {client} for malware.",
            ],
        )


def _shorten(name: str, limit: int = 60) -> str:
    return name if len(name) <= limit else f"{name[: limit // 2]}…{name[-limit // 2 + 1 :]}"
