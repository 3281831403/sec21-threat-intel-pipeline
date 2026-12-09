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
MAX_STR = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _is_int(value):
    # bool is a subclass of int; verdicts/seens must be plain integers.
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and canonicalise every field."""
    if not isinstance(raw, dict):
        raise Rejected("not-a-mapping")
    present = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        present[name] = raw[name]

    iid = present["iid"]
    if not isinstance(iid, str) or not iid.strip() or len(iid.strip()) > MAX_STR:
        raise Rejected("bad:iid")
    iid = iid.strip()

    seen = present["seen"]
    if not _is_int(seen) or seen <= 0 or seen > MAX_SEEN:
        raise Rejected("bad:seen")

    value = present["value"]
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > MAX_STR:
        raise Rejected("bad:value")
    value = value.strip().lower()

    source = present["source"]
    if not isinstance(source, str) or not source.strip() or len(source.strip()) > MAX_STR:
        raise Rejected("bad:source")
    source = source.strip().lower()
    if source not in FEEDS:
        raise Rejected("bad:source")

    tlp = present["tlp"]
    if not isinstance(tlp, str) or not tlp.strip():
        raise Rejected("bad:tlp")
    tlp = tlp.strip().upper()
    if tlp not in TLPS:
        raise Rejected("bad:tlp")

    kind = present["kind"]
    if not isinstance(kind, str) or not kind.strip() or len(kind.strip()) > MAX_STR:
        raise Rejected("bad:kind")
    kind = kind.strip().lower()
    if kind not in KINDS:
        raise Rejected("bad:kind")

    confidence = present["confidence"]
    if not _is_int(confidence) or confidence < 0 or confidence > MAX_CONFIDENCE:
        raise Rejected("bad:confidence")

    label = present["label"]
    if not _is_int(label) or label not in (0, 1):
        raise Rejected("bad:label")

    return {
        "iid": iid,
        "seen": seen,
        "value": value,
        "source": source,
        "tlp": tlp,
        "kind": kind,
        "confidence": confidence,
        "label": label,
    }


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, refusing malformed and duplicate rows."""
    accepted = []
    rejected = []
    seen_iids = set()
    for position, raw in enumerate(rows):
        bump(meter, "ingest_ops")
        try:
            record = normalize_record(raw, meter)
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
            continue
        if record["iid"] in seen_iids:
            rejected.append({"index": position, "reason": "duplicate:iid"})
            continue
        seen_iids.add(record["iid"])
        accepted.append(record)
    return {"accepted": accepted, "rejected": rejected}
