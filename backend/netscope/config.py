"""Every detection threshold in one place, with the reasoning next to it."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Thresholds:
    # New device: on a first run everything is new, so devices seen during the
    # learning period are recorded without raising an alert.
    learning_seconds: float = 60

    # Port scan: normal software contacts a few ports on a host, not dozens.
    scan_window: float = 30
    scan_ports: int = 15  # distinct ports on one host
    scan_hosts: int = 20  # distinct local hosts on one port

    # Slow scan: somebody who avoids the limits above. Over hours normal devices also use
    # many ports, so only attempts that nobody answered count.
    slow_scan_window: float = 6 * 3600
    slow_scan_ports: int = 15
    slow_scan_hosts: int = 20

    # Traffic spike: compared with the recent median, which one burst cannot skew.
    spike_bin_seconds: int = 5
    spike_history_bins: int = 60  # five minutes of context
    spike_min_history: int = 12  # say nothing during the first minute
    spike_factor: float = 4
    spike_deviations: float = 6
    spike_floor: float = 1_000_000  # bytes/s (8 Mbit/s); smaller bursts are ordinary
    spike_sustained_bins: int = 2
    spike_accept_bins: int = 24  # after two minutes the new level is the normal level

    # ARP spoofing: the previous owner of the address was active this recently.
    arp_active_seconds: float = 120
    arp_flap_window: float = 300

    # Suspicious DNS.
    dns_window: float = 60
    tunnel_unique_names: int = 20  # distinct long names under one domain
    tunnel_label_length: int = 25
    tunnel_entropy: float = 3.3  # bits per character; English words are near 2.5-3
    nxdomain_unique: int = 15  # distinct failed domains from one client

    # Unusual behaviour: compared with what the same device did before.
    behaviour_floor: float = 50e6  # bytes in five minutes; less is never remarkable
    behaviour_factor: float = 4  # times the amount of its busiest five percent
    behaviour_simple: int = 10  # a device with more services is no single-purpose device
    behaviour_hour_floor: float = 1e6
    behaviour_hour_days: int = 7  # days NetScope must have watched at that hour

    # Alerts with the same key merge if the activity resumes within this time.
    merge_seconds: float = 300
