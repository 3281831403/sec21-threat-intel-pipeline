"""Deterministic threat-intel corpus used by the public checks.

The corpus is generated from a seed only, so every check that names the same
seed and sizes sees exactly the same rows.
"""

import random

FEEDS = ("otx", "abusech", "spamhaus", "misp", "internal", "partner")
TLPS = ("CLEAR", "GREEN", "AMBER", "RED")
KINDS = ("domain", "ipv4", "url", "hash")
WATCH_FEEDS = {"spamhaus", "misp"}
SEVERE_TLP = {"AMBER", "RED"}
RISKY_KINDS = {"url", "hash"}
CONF_BANDS = (40, 70, 90)
CONFIDENCES = (12, 33, 55, 78, 93, 99)


def band_of(confidence):
    for position, edge in enumerate(CONF_BANDS):
        if confidence < edge:
            return "g" + str(position)
    return "g3"


def _row(rnd, position, values, watched, dirty, noise):
    value = values[rnd.randrange(len(values))]
    source = rnd.choice(FEEDS)
    tlp = rnd.choice(TLPS)
    kind = rnd.choice(KINDS)
    confidence = rnd.choice(CONFIDENCES)
    points = (
        int(source in WATCH_FEEDS)
        + int(tlp in SEVERE_TLP)
        + int(kind in RISKY_KINDS)
        + int(band_of(confidence) == "g3")
        + int(watched[value])
    )
    label = 1 if points >= 3 else 0
    if rnd.random() < noise:
        label ^= 1
    value_raw = value.upper() if rnd.random() < dirty else value
    source_raw = " " + source.upper() + " " if rnd.random() < dirty else source
    tlp_raw = tlp.lower() if rnd.random() < dirty else tlp
    kind_raw = kind.upper() if rnd.random() < dirty else kind
    return {
        "iid": "t%05d" % position,
        "seen": 1_700_000_000 + position,
        "value": value_raw,
        "source": source_raw,
        "tlp": tlp_raw,
        "kind": kind_raw,
        "confidence": confidence,
        "label": label,
    }


def make_corpus(seed, rows, queries, dirty=0.3, noise=0.03, focus=None):
    """Return ``(training_rows, query_rows)`` for one seed.

    ``focus`` limits the query rows to the first ``focus`` indicators, which
    produces a warm, repetitive query stream.
    """
    rnd = random.Random(seed)
    values = ["i%03d.ioc" % position for position in range(36)]
    watched = {value: position % 4 == 0 for position, value in enumerate(values)}
    train = [_row(rnd, position, values, watched, dirty, noise) for position in range(rows)]
    query_values = values[:focus] if focus else values
    test = [_row(rnd, position + rows, query_values, watched, dirty, noise)
            for position in range(queries)]
    return train, test


def truth_of(rows):
    return {row["iid"]: row["label"] for row in rows}


def quality(decisions, truth):
    """Return ``(recall, precision, f1)`` of the flag column."""
    tp = fp = fn = 0
    for hit in decisions:
        wanted = truth.get(hit["iid"], 0)
        if hit["flag"] and wanted:
            tp += 1
        elif hit["flag"]:
            fp += 1
        elif wanted:
            fn += 1
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    return recall, precision, f1


def malformed_rows(count, seed=9001):
    """Rows that a strict reader must refuse."""
    out = []
    for position in range(count):
        kind = position % 6
        row = {
            "iid": "m%05d" % position,
            "seen": 1_700_000_000 + position,
            "value": "i%03d.ioc" % (position % 20),
            "source": "spamhaus",
            "tlp": "AMBER",
            "kind": "url",
            "confidence": 88,
            "label": 1,
        }
        if kind == 0:
            del row["value"]
        elif kind == 1:
            row["tlp"] = "PURPLE"
        elif kind == 2:
            row["confidence"] = -5
        elif kind == 3:
            row["label"] = "yes"
        elif kind == 4:
            row["kind"] = "dns-tunnel"
        else:
            row["seen"] = 0
        out.append(row)
    return out