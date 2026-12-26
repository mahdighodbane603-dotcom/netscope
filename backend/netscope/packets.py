"""Saved packets, for sessions where the user asked for them.

NetScope normally forgets packet contents at once. If someone wants to look
inside packets, the frames of that session go to one file per session in
`data/captures`. The files stay on this computer, are limited in size, and are
deleted after a set time, together with their session, or on request.
"""

from __future__ import annotations

import logging
import os
import struct
import time
from collections.abc import Iterable
from pathlib import Path

from netscope.models import ETHERNET, RawFrame

log = logging.getLogger(__name__)

SIZE_LIMIT = 500 * 1024 * 1024
_HOUR = 3600


class PacketWriter:
    """Writes the classic PCAP format. The first frame decides the link type."""

    def __init__(self, path: Path, limit: int = SIZE_LIMIT) -> None:
        self.path = path
        self.size, self.count, self.full = 0, 0, False
        self._limit = limit
        self._linktype = ETHERNET
        self._file = path.open("xb", buffering=0)
        self._waiting = bytearray()
        os.chmod(path, 0o600)
        give_to_user(path)

    def write(self, frames: Iterable[RawFrame]) -> None:
        if self._file.closed:
            return
        for frame in frames:
            if not self.count:
                self._start(frame.linktype)
            if frame.linktype != self._linktype:
                continue
            if self.size + 16 + len(frame.data) > self._limit:
                self.full = True
                break
            seconds = int(frame.ts)
            microseconds = int((frame.ts - seconds) * 1e6)
            length = max(frame.wire_len, len(frame.data))
            self._put(struct.pack("<IIII", seconds, microseconds, len(frame.data), length))
            self._put(frame.data)
            self.count += 1
            if len(self._waiting) > 1 << 20:
                self._flush()
        self._flush()
        if self.full:
            self.close()

    def _put(self, data: bytes) -> None:
        self._waiting += data
        self.size += len(data)

    def _flush(self) -> None:
        # Whole packets only: TShark may be reading the file at this moment.
        self._file.write(self._waiting)
        self._waiting.clear()

    def _start(self, linktype: int) -> None:
        self._linktype = linktype
        self._put(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 1 << 18, linktype))

    def close(self) -> None:
        if not self._file.closed and not self.size:
            self._start(ETHERNET)  # without packets it is still a valid file
            self._flush()
        self._file.close()


def give_to_user(path: Path) -> None:
    """With `sudo netscope`, the file must belong to the user who runs TShark."""
    if "SUDO_UID" in os.environ and getattr(os, "geteuid", lambda: 1)() == 0:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))


class CaptureStore:
    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def path(self, session_id: int) -> Path | None:
        for suffix in (".pcap", ".pcapng"):
            path = self._folder / f"{session_id}{suffix}"
            if path.exists():
                return path
        return None

    def create(self, session_id: int) -> PacketWriter:
        self._folder.mkdir(parents=True, exist_ok=True)
        return PacketWriter(self._folder / f"{session_id}.pcap")

    def adopt(self, session_id: int, upload: Path) -> Path:
        """Keeps an uploaded file, in its own format, instead of deleting it."""
        self._folder.mkdir(parents=True, exist_ok=True)
        with upload.open("rb") as file:
            suffix = ".pcapng" if file.read(4) == b"\x0a\x0d\x0d\x0a" else ".pcap"
        path = self._folder / f"{session_id}{suffix}"
        upload.replace(path)
        os.chmod(path, 0o600)
        os.utime(path)  # the time until deletion starts now
        give_to_user(path)
        return path

    def delete(self, session_id: int) -> bool:
        path = self.path(session_id)
        return bool(path) and self._remove(path)

    def delete_old(self, hours: int, sessions: Iterable[int], now: float | None = None) -> int:
        """Removes files that are too old or whose session no longer exists."""
        if not self._folder.is_dir():
            return 0
        known = {str(number) for number in sessions}
        cutoff = (now or time.time()) - hours * _HOUR
        return sum(
            self._remove(path)
            for path in self._folder.glob("*.pcap*")
            if path.stem not in known or path.stat().st_mtime < cutoff
        )

    @staticmethod
    def _remove(path: Path) -> bool:
        try:
            path.unlink(missing_ok=True)
        except OSError:  # Windows: still open in Wireshark. The next clean-up tries again.
            log.warning("Could not delete %s yet", path.name)
            return False
        return True
