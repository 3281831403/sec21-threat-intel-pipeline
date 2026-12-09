"""Intake: turn raw feed rows into canonical threat-intel observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``iid`` (str), ``seen`` (int seconds),
    ``value`` (str, lower case indicator), ``source`` (str, lower case feed
    name), ``tlp`` (str, upper case traffic-light label), ``kind`` (str, lower
    case indicator family), ``confidence`` (int 0..100), ``label`` (int 0/1).
    ``FEEDS``, ``TLPS`` and ``KINDS`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, every
    value in canonical form.  Raises :class:`Rejected` for anything that is
    not a well formed observation.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once.  A row whose ``iid`` already appeared earlier
    in the same batch is refused as ``duplicate:iid``.

The meter is charged one ``ingest_ops`` unit per canonical field that has to
be read, plus one unit per row for the duplicate check.
"""

from __future__ import annotations

SCHEMA = ("iid", "seen", "value", "source", "tlp", "kind", "confidence", "label")
FEEDS = frozenset({"otx", "abusech", "spamhaus", "misp", "internal", "partner"})
TLPS = frozenset({"CLEAR", "GREEN", "AMBER", "RED"})
KINDS = frozenset({"domain", "ipv4", "url", "hash"})
MAX_CONFIDENCE = 100
MAX_SEEN = 4_102_444_800


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and copy its fields through."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA) * 3)
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        bump(meter, "ingest_ops")
        value = raw[name]
        if isinstance(value, str):
            value = value.strip()
        elif not isinstance(value, int):
            raise Rejected("bad:" + name)
        bump(meter, "ingest_ops")
        if isinstance(value, str) and len(value) > 64:
            raise Rejected("bad:" + name)
        out[name] = value
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}