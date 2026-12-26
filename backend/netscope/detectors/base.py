from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from netscope.models import Alert, Packet


class Detector(Protocol):
    """Looks at one packet at a time and yields an alert when a rule matches.

    Detectors use packet timestamps, never the system clock, so the same capture
    always produces the same alerts.
    """

    def inspect(self, packet: Packet) -> Iterable[Alert]: ...
