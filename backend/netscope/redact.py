"""Privacy mask: makes a snapshot safe to show in a screenshot or video.

It runs on the server, on the finished snapshot, so no view can forget to use
it. The same value always gets the same stand-in, which keeps the data readable.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterable
from typing import Any

_MAC = re.compile(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", re.I)
_IPV4 = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<![\w:])(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{3,39}(?![\w:])", re.I)
_SHORTENED = re.compile(r"[^\s,]+…[^\s,]+")  # long DNS names cut inside alerts
_DOMAIN = re.compile(r"(?<![\w.-])(?:[^\s.,:;()]+\.)+[a-z][a-z0-9-]+(?![\w-])", re.I)
_STAND_IN = re.compile(r"\b(?:MAC|IP|name)-[0-9a-f]{6}\b")

# Fields that hold nothing but a name, whatever it looks like.
_NAME_FIELDS = {"hostname", "label", "name", "source", "server_name"}
# Fields the interface depends on; they never contain network data.
_SAFE_FIELDS = {
    "mode",
    "status",
    "kind",
    "severity",
    "role",
    "type",
    "vendor",
    "protocol",
    "service",
    "services",
    "country",
    "code",
    "provider",
    "verdict",
    "level",
    "size",
    "time",
}


class Redactor:
    def __init__(self) -> None:
        # A random salt per run: stand-ins cannot be reversed by hashing guesses.
        self._salt = secrets.token_bytes(16)
        self._originals: dict[str, str] = {}
        self._names: frozenset[str] = frozenset()
        self._known: re.Pattern | None = None

    def remember(self, names: Iterable[str]) -> None:
        """Device names also appear inside sentences, where only a list can find them."""
        new = self._names | {name for name in names if len(name) > 1}
        if new != self._names:
            options = "|".join(re.escape(n) for n in sorted(new, key=len, reverse=True))
            self._names, self._known = new, re.compile(rf"(?<!\w)(?:{options})(?!\w)", re.I)

    def apply(self, value: Any, field: str = "") -> Any:
        if isinstance(value, dict):
            return {key: self.apply(item, key) for key, item in value.items()}
        if isinstance(value, list):
            return [self.apply(item, field) for item in value]
        if not isinstance(value, str) or not value or field in _SAFE_FIELDS:
            return value
        if field in _NAME_FIELDS:
            return self._stand_in("name", value)
        if self._known:
            value = self._known.sub(lambda m: self._stand_in("name", m[0]), value)
        for pattern, prefix in (
            (_MAC, "MAC"),
            (_IPV4, "IP"),
            (_IPV6, "IP"),
            (_SHORTENED, "name"),
            (_DOMAIN, "name"),
        ):
            value = pattern.sub(lambda m, p=prefix: self._stand_in(p, m[0]), value)
        return value

    def _stand_in(self, prefix: str, value: str) -> str:
        digest = hashlib.blake2s(value.lower().encode(), key=self._salt, digest_size=3)
        stand_in = f"{prefix}-{digest.hexdigest()}"
        self._originals[stand_in] = value
        return stand_in

    def restore(self, text: str) -> str:
        """Turns stand-ins back into the real values, for lookups in the database."""
        return _STAND_IN.sub(lambda m: self._originals.get(m[0], m[0]), text)
