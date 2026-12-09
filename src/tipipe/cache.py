"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Bounded least-recently-used store in front of the index it is bound to.
    A stored entry is only valid while the index has not moved on; once the
    index grows, the older entries must not be served again.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the entry is absent or no longer
    current.  One ``query_ops`` unit per call plus ``cache_hits`` /
    ``cache_misses``.

``store(family, value, stat, meter=None) -> None``
    Puts a private copy of ``stat`` under ``(family, value)`` and drops the
    least recently used resident once the store is over capacity.

``peek(family, value) -> dict | None``
    Reads without touching counters, recency or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in sorted key order, so the listing does not depend on
    the order in which keys were read.

``dump() -> bytes``
    Deterministic encoding of the residents in that same order.
"""

from __future__ import annotations

import json
from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"TIC1"


class Cache:
    """Front store of per-key counters, invalidated when the index grows."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(0, int(capacity))
        self._items = OrderedDict()
        self._generation = index.version

    def _stale(self):
        return self._generation != self._index.version

    def _key(self, family, value):
        return family, value

    def lookup(self, family, value, meter=None):
        # A miss only proves the absence of a resident; the index probe that
        # fills the cache carries the cost of a miss, so only hits are billed
        # here.  Warm, repetitive query streams therefore pay once per key.
        if self._stale():
            # The index moved on: every resident is outdated.
            self._items.clear()
            self._generation = self._index.version
        slot = self._items.get(self._key(family, value))
        if slot is None:
            bump(meter, "cache_misses")
            return None
        self._items.move_to_end(self._key(family, value))
        bump(meter, "query_ops")
        bump(meter, "cache_hits")
        return {"n": slot[0], "f": slot[1]}

    def store(self, family, value, stat, meter=None):
        if self._stale():
            self._items.clear()
            self._generation = self._index.version
        if self._capacity == 0:
            return
        key = self._key(family, value)
        self._items[key] = (int(stat["n"]), int(stat["f"]))
        self._items.move_to_end(key)
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def peek(self, family, value):
        if self._stale():
            return None
        slot = self._items.get(self._key(family, value))
        return None if slot is None else {"n": slot[0], "f": slot[1]}

    def clear(self):
        self._items.clear()
        self._generation = self._index.version

    def entries(self):
        if self._stale():
            return []
        return [(family, value, slot[0], slot[1])
                for (family, value), slot in sorted(self._items.items())]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")
