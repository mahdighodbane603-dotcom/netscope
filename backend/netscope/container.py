"""Running inside a container, for example with Docker.

A container has a network of its own. NetScope then cannot see the real one, and has
to say so instead of capturing the traffic of an empty network.
"""

from pathlib import Path

NO_NETWORK = (
    "NetScope runs in a container, which cannot see your network. Use the demo or open a "
    "capture file, or start NetScope without Docker."
)

_MARKS = ("/.dockerenv", "/run/.containerenv")  # written by Docker and by Podman

own_network = False  # set by `--in-container`


def is_container() -> bool:
    return any(Path(mark).exists() for mark in _MARKS)
