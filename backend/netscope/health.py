"""One number for the state of the network, with every reason behind it.

The score starts at 100. Each finding takes away a fixed number of points, up to
a limit per kind of finding, so ten small remarks never look worse than one
serious alert, and fixing one of several problems always shows. The list of
reasons adds up to exactly the missing points.

It only judges what NetScope saw. A quiet capture is not proof of a safe network,
and the text says so.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from netscope.services import UNENCRYPTED
from netscope.tls import OUTDATED

LEVELS = ((85, "good"), (65, "fair"), (40, "attention"), (0, "risk"))
_ALERTS = {"critical": (30, 45), "high": (12, 24), "medium": (5, 10)}  # points each, at most
_WORDS = {"critical": "critical alert", "high": "high-priority alert", "medium": "medium alert"}


def assess(
    *,
    packets: int,
    alerts: Iterable[Mapping],
    devices: Iterable[Mapping],
    services: Mapping[str, int],
    tls_versions: Mapping[int, int],
    dns_queries: int,
    dns_failures: int,
) -> dict | None:
    """Returns None when there is no traffic to judge."""
    if not packets:
        return None
    lost: list[dict] = []
    fine: list[str] = []

    def lose(points: int, title: str, detail: str, page: str) -> None:
        lost.append({"points": points, "title": title, "detail": detail, "page": page})

    counted = [a for a in alerts if not (a["reviewed"] or a["muted"])]
    for severity, (each, most) in _ALERTS.items():
        titles = [a["title"] for a in counted if a["severity"] == severity]
        if number := len(titles):
            more = f", and {number - 3} more" if number > 3 else ""
            lose(
                min(number * each, most),
                f"{number} open {_WORDS[severity]}{'s' if number > 1 else ''}",
                "; ".join(titles[:3]) + more,
                "alerts",
            )
    if not any(a["severity"] in _ALERTS for a in counted):
        fine.append("No open alerts that need attention")

    for name, points in (("Telnet", 10), ("FTP", 10), ("HTTP", 4)):
        if services.get(name):
            lose(points, f"{name} is in use", UNENCRYPTED[name], "encryption")
    if not any(services.get(name) for name in ("Telnet", "FTP", "HTTP")):
        fine.append("No common service without encryption was seen")

    old = sum(number for version, number in tls_versions.items() if version in OUTDATED)
    if old:
        lose(
            8,
            "Outdated encryption is in use",
            "At least one server still uses TLS 1.1 or older, which has known weaknesses. "
            "Often an old device that needs an update.",
            "encryption",
        )
    elif any(tls_versions.values()):
        fine.append("Every encrypted connection used a current TLS version")

    devices = list(devices)
    strangers = [d for d in devices if not (d["trusted"] or d["label"] or d["role"])]
    if any(d["trusted"] for d in devices):  # only once the trusted list is in use
        if strangers:
            lose(
                min(3 * len(strangers), 15),
                f"{len(strangers)} device{'s are' if len(strangers) > 1 else ' is'} not trusted",
                "Name the devices you know or mark them as trusted.",
                "devices",
            )
        else:
            fine.append("Every device is known to you")

    if dns_queries >= 50 and dns_failures / dns_queries > 0.2:
        lose(
            5,
            "Many names that do not exist",
            f"{dns_failures / dns_queries:.0%} of all lookups failed. Usually a wrong setting; "
            "malware searching for its server looks the same.",
            "dns",
        )

    score = max(0, 100 - sum(item["points"] for item in lost))
    return {
        "score": score,
        "level": next(name for limit, name in LEVELS if score >= limit),
        "lost": sorted(lost, key=lambda item: -item["points"]),
        "fine": fine,
    }
