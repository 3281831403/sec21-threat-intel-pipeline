"""Indicator index: per-key sighting and malicious-verdict counters.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families: ``("value", "source", "tlp", "kind",
    "band")``.

``band_of(confidence) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.  ``band``
    is derived from the confidence, every other family reads its own field.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters.  Charged one ``index_ops``
    unit per family.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and malicious counts for that key, ``{"n": 0, "f": 0}`` when the
    key was never seen.  Always a fresh mapping, never internal storage.

``Index.prior() -> float``
    Observed malicious rate over every record folded in, clamped to
    ``[0.02, 0.6]``; ``0.15`` while the index is empty.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters, keys in sorted order.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Deterministic compact encoding of the counters, independent of the order
    in which records were added, and small enough to ship with the model.
"""

from __future__ import annotations

from .ingest import bump

FAMILIES = ("value", "source", "tlp", "kind", "band")
FIELD = {"value": "value", "source": "source", "tlp": "tlp", "kind": "kind"}
CONF_BANDS = (40, 70, 90)
HEADER = b"TIX1"
PRIOR_EMPTY = 0.15
PRIOR_MIN = 0.02
PRIOR_MAX = 0.6


def band_of(confidence):
    """Bucket a confidence score into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if confidence < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["confidence"])
    return record[FIELD[family]]


def _encode_varint(number):
    """Unsigned LEB128 encoding of a non-negative integer."""
    out = bytearray()
    while number >= 0x80:
        out.append((number & 0x7F) | 0x80)
        number >>= 7
    out.append(number)
    return bytes(out)


def _decode_varint(data, position):
    number = 0
    shift = 0
    while True:
        byte = data[position]
        position += 1
        number |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return number, position
        shift += 7


class Index:
    """Counters keyed by ``(family, value)`` over five attribute families."""

    def __init__(self):
        self._stats = {}
        self._total = 0
        self._malicious = 0
        self.version = 0

    def add(self, record, meter=None):
        """Fold one canonical record into every family's counters."""
        label = 1 if record.get("label") == 1 else 0
        self._total += 1
        self._malicious += label
        for family in FAMILIES:
            bump(meter, "index_ops")
            key = (family, key_of(family, record))
            cell = self._stats.get(key)
            if cell is None:
                cell = [0, 0]
                self._stats[key] = cell
            cell[0] += 1
            cell[1] += label
        self.version += 1

    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        if self._total == 0:
            return PRIOR_EMPTY
        rate = self._malicious / self._total
        return min(PRIOR_MAX, max(PRIOR_MIN, rate))

    def totals(self):
        """Total record and malicious counts used by the scorer."""
        return self._total, self._malicious

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats)

    def dump(self, meter=None):
        """Compact, order-independent binary encoding of the counters."""
        out = bytearray(HEADER)
        out += _encode_varint(self._total)
        out += _encode_varint(self._malicious)
        out += _encode_varint(len(self._stats))
        for family, value in sorted(self._stats):
            n, f = self._stats[(family, value)]
            encoded = value.encode("utf-8")
            out.append(FAMILIES.index(family))
            out += _encode_varint(len(encoded))
            out += encoded
            out += _encode_varint(n)
            out += _encode_varint(f)
        return bytes(out)

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        position = len(HEADER)
        instance = cls()
        total, position = _decode_varint(data, position)
        malicious, position = _decode_varint(data, position)
        count, position = _decode_varint(data, position)
        for _ in range(count):
            family_index = data[position]
            position += 1
            length, position = _decode_varint(data, position)
            value = data[position:position + length].decode("utf-8")
            position += length
            n, position = _decode_varint(data, position)
            f, position = _decode_varint(data, position)
            instance._stats[(FAMILIES[family_index], value)] = [n, f]
        instance._total = total
        instance._malicious = malicious
        return instance
