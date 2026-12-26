"""Sliding-window counting of distinct items, the basis of several detectors."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Hashable


class SlidingSet:
    """Distinct items seen during the last `window` seconds."""

    __slots__ = ("_items", "_window")

    def __init__(self, window: float) -> None:
        self._window = window
        self._items: dict[Hashable, float] = {}  # oldest first

    def add(self, item: Hashable, ts: float) -> None:
        self._items.pop(item, None)  # re-insert so the dict stays ordered by time
        self._items[item] = ts
        while True:
            oldest = next(iter(self._items))
            if ts - self._items[oldest] <= self._window:
                break
            del self._items[oldest]

    def discard(self, item: Hashable) -> None:
        self._items.pop(item, None)

    @property
    def span(self) -> float:
        """Seconds between the oldest and the newest item."""
        times = list(self._items.values())
        return times[-1] - times[0] if times else 0

    def __len__(self) -> int:
        return len(self._items)

    def items(self) -> list:
        return list(self._items)


class WindowedGroups:
    """One SlidingSet per group, e.g. the ports contacted per (source, target).

    Forged source addresses could create endless groups, so the least recently
    used one is dropped once `max_groups` is reached.
    """

    def __init__(self, window: float, max_groups: int = 10_000) -> None:
        self._window = window
        self._max = max_groups
        self._groups: OrderedDict[Hashable, SlidingSet] = OrderedDict()

    def add(self, group: Hashable, item: Hashable, ts: float) -> SlidingSet:
        members = self._groups.get(group)
        if members is None:
            members = self._groups[group] = SlidingSet(self._window)
            if len(self._groups) > self._max:
                self._groups.popitem(last=False)
        else:
            self._groups.move_to_end(group)
        members.add(item, ts)
        return members

    def discard(self, group: Hashable, item: Hashable) -> None:
        if (members := self._groups.get(group)) is not None:
            members.discard(item)
            if not members:
                del self._groups[group]

    def drop(self, group: Hashable) -> None:
        self._groups.pop(group, None)

    def __len__(self) -> int:
        return len(self._groups)
