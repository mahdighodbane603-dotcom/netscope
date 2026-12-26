"""What changed between two stored sessions."""

from __future__ import annotations

from netscope.db import Repository

SHOWN = 50


def compare(repository: Repository, before: dict, after: dict) -> dict:
    """`before` and `after` are session rows. Lists are cut to `SHOWN` entries."""
    a, b = before["id"], after["id"]
    totals = [
        {"what": what, "before": before[what], "after": after[what]}
        for what in ("bytes", "packets", "devices", "connections", "dns_records", "alerts")
    ]
    totals.insert(0, {"what": "seconds", "before": _seconds(before), "after": _seconds(after)})

    old_services, new_services = repository.services(a), repository.services(b)
    services = [
        {"service": s, "before": old_services.get(s, 0), "after": new_services.get(s, 0)}
        for s in old_services.keys() | new_services.keys()
    ]
    services.sort(key=lambda row: (-max(row["before"], row["after"]), row["service"]))

    devices = [{d["mac"]: d for d in repository.session_devices(n)} for n in (a, b)]
    return {
        "before": before,
        "after": after,
        "totals": totals,
        "services": services[:SHOWN],
        "devices": _changes(*devices),
        "names": _changes(repository.names(a), repository.names(b)),
        "destinations": _changes(repository.remote_hosts(a), repository.remote_hosts(b)),
    }


def _seconds(session: dict) -> float:
    if not session["first_packet_at"]:
        return 0
    return round(session["last_packet_at"] - session["first_packet_at"], 1)


def _changes(before: dict[str, dict], after: dict[str, dict]) -> dict:
    """The values are kept in order, so the busiest come first."""
    new = [value for key, value in after.items() if key not in before]
    gone = [value for key, value in before.items() if key not in after]
    return {
        "new": new[:SHOWN],
        "new_count": len(new),
        "gone": gone[:SHOWN],
        "gone_count": len(gone),
        "both": len(before.keys() & after.keys()),
    }
