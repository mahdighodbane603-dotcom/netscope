"""Answers that combine several tables of one stored session."""

from __future__ import annotations

from netscope import geo
from netscope.activity import Baseline
from netscope.db import Repository
from netscope.health import assess
from netscope.services import UNENCRYPTED, dns_provider
from netscope.sources.demo import DEMO_PLACES
from netscope.tls import OUTDATED, VERSIONS

_ENCRYPTED_DNS = ("DNS over HTTPS", "DNS over TLS", "DNS over QUIC")


def session_health(repository: Repository, session: dict) -> dict | None:
    dns = repository.dns_totals(session["id"])
    return assess(
        packets=session["packets"],
        alerts=repository.alerts(session["id"]),
        devices=repository.session_devices(session["id"]),
        services=repository.services(session["id"], in_use=True),
        tls_versions=repository.tls_versions(session["id"]),
        dns_queries=dns["queries"],
        dns_failures=dns["failures"],
    )


def encryption(repository: Repository, session_id: int) -> dict:
    """What was readable on the way, what was not, and who answered DNS questions."""
    services = repository.services(session_id, in_use=True)
    versions = repository.tls_versions(session_id)
    dns = repository.dns_totals(session_id)
    encrypted = repository.connections_by_service(session_id, _ENCRYPTED_DNS)
    return {
        "tls": {
            "connections": sum(versions.values()),
            "unnamed": repository.unnamed_tls(session_id),
            "versions": [
                {
                    "version": VERSIONS.get(version, "Not seen"),
                    "outdated": version in OUTDATED,
                    "connections": number,
                }
                for version, number in sorted(versions.items(), reverse=True)
            ],
        },
        "quic_bytes": services.get("QUIC", 0),
        "readable": [
            {"service": name, "bytes": services[name], "why": why}
            for name, why in UNENCRYPTED.items()
            if name in services
        ],
        "dns": {
            "queries": dns["queries"],
            "clients": dns["clients"],
            "encrypted": [
                {**row, "provider": dns_provider(row["server_ip"], row["server_name"])}
                for row in encrypted
            ],
        },
    }


def destinations(repository: Repository, session: dict) -> dict:
    """Internet addresses grouped by the country they are registered in."""
    demo = session["mode"] == "demo"
    grouped: dict[str, dict] = {}
    unknown = {"hosts": 0, "bytes": 0}
    for host in repository.remote_hosts(session["id"]).values():
        code = DEMO_PLACES.get(host["ip"], "") if demo else geo.country_of(host["ip"])
        size = host["bytes_sent"] + host["bytes_received"]
        if code not in geo.places():
            unknown["hosts"] += 1
            unknown["bytes"] += size
            continue
        name, longitude, latitude = geo.places()[code]
        place = grouped.setdefault(
            code,
            {
                "code": code, "country": name, "longitude": longitude, "latitude": latitude,
                "hosts": 0, "bytes_sent": 0, "bytes_received": 0, "top": [],
            },
        )  # fmt: skip
        place["hosts"] += 1
        place["bytes_sent"] += host["bytes_sent"]
        place["bytes_received"] += host["bytes_received"]
        if len(place["top"]) < 10:  # the hosts come sorted by traffic
            place["top"].append(host)
    places = sorted(grouped.values(), key=lambda p: -(p["bytes_sent"] + p["bytes_received"]))
    return {"invented": demo, "places": places, "unknown": unknown}


def baseline_dict(baseline: Baseline | None) -> dict | None:
    if baseline is None:
        return None
    return {
        "ready": baseline.ready,
        "steps": baseline.steps,
        "days": baseline.days,
        "typical": baseline.typical,
        "busy": baseline.busy,
        "services": sorted(baseline.services),
    }
