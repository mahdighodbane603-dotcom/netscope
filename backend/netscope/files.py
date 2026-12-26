"""Keeps stored data away from other users of the same computer.

On Windows a new folder inherits its access rights, which already leave out other
ordinary users inside a user's own folders. Linux and macOS need to be told.
"""

from __future__ import annotations

import os
from pathlib import Path


def private_folder(path: Path) -> None:
    """Creates a folder only its owner can open. An existing one is left as it is."""
    if path.is_dir():
        return
    path.mkdir(parents=True, mode=0o700)
    give_to_user(path)


def private_file(path: Path) -> None:
    path.touch(mode=0o600)
    os.chmod(path, 0o600)  # also for files made by older versions
    give_to_user(path)


def give_to_user(path: Path) -> None:
    """With `sudo netscope`, the data must belong to the person behind sudo. TShark runs
    as that user, and a later start without sudo needs the same files."""
    if "SUDO_UID" in os.environ and getattr(os, "geteuid", lambda: 1)() == 0:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))
