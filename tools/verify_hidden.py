"""Exhaustive local check of every delivery requirement from the task brief."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import tipipe  # noqa: E402
from tipipe import ingest, index as index_mod, cache as cache_mod  # noqa: E402
from corpus import make_corpus, malformed_rows, quality, truth_of  # noqa: E402

failures = []
checks = 0


def check(name, cond, detail=""):
    global checks
    checks += 1
    if not cond:
        failures.append("%s %s" % (name, detail))
        print("FAIL %s %s" % (name, detail))
    else:
        print("ok   %s %s" % (name, detail))


def run_profile(seed, rows, queries, noise=0.03, dirty=0.3, focus=None):
    train, test = make_corpus(seed, rows, queries, dirty=dirty,
                              noise=noise, focus=focus)
    truth = truth_of(test)
    out = tipipe.run(train, test, truth)
    pipe = tipipe.Pipeline()
    pipe.ingest(train)
    pipe.query(test)
    counters = pipe.metrics()
    recall, precision, f1 = quality(out["decisions"], truth)
    return {
        "f1": f1, "recall": recall, "precision": precision,
        "query_ops": counters.get("query_ops", 0),
        "ingest_ops": counters.get("ingest_ops", 0),
        "bytes": len(pipe.snapshot()),
        "entries": pipe.index.entries(),
        "pipe": pipe, "out": out, "train": train, "test": test,
        "truth": truth,
    }


# ---- quality at the two main scales -------------------------------------
large = run_profile(7101, 1200, 600)
check("large f1>=0.79", large["f1"] >= 0.79, "%.4f" % large["f1"])
check("large query_ops<=3320", large["query_ops"] <= 3320, str(large["query_ops"]))
check("large ingest_ops<=11340", large["ingest_ops"] <= 11340, str(large["ingest_ops"]))
check("large bytes<=1304", large["bytes"] <= 1304, str(large["bytes"]))

small = run_profile(5101, 600, 300)
check("small f1>=0.72", small["f1"] >= 0.72, "%.4f" % small["f1"])
check("small query_ops<=1745", small["query_ops"] <= 1745, str(small["query_ops"]))
check("small ingest_ops<=5670", small["ingest_ops"] <= 5670, str(small["ingest_ops"]))

# low-noise and noisier batches
quiet = run_profile(6101, 1200, 600, noise=0.0)
check("low-noise f1>=0.81", quiet["f1"] >= 0.81, "%.4f" % quiet["f1"])
noisy = run_profile(6102, 1200, 600, noise=0.10)
check("noisy f1>=0.72", noisy["f1"] >= 0.72, "%.4f" % noisy["f1"])

# repeated-indicator-heavy stream
repeated = run_profile(5201, 600, 300, focus=4)
check("repeated query_ops<=1119", repeated["query_ops"] <= 1119,
      str(repeated["query_ops"]))
check("repeated f1>=0.72", repeated["f1"] >= 0.72, "%.4f" % repeated["f1"])

# ---- ten-x scale ---------------------------------------------------------
huge = run_profile(8101, 12000, 6000)
check("10x query_ops<=31670", huge["query_ops"] <= 31670, str(huge["query_ops"]))
check("10x ingest_ops<=113400", huge["ingest_ops"] <= 113400, str(huge["ingest_ops"]))
check("10x bytes<=1428", huge["bytes"] <= 1428, str(huge["bytes"]))
check("10x f1>=0.79", huge["f1"] >= 0.79, "%.4f" % huge["f1"])
check("10x entries==54", huge["entries"] == 54, str(huge["entries"]))

# ---- second ingest snapshot budget --------------------------------------
pipe = tipipe.Pipeline()
train1, _ = make_corpus(5202, 600, 0)
pipe.ingest(train1)
size1 = len(pipe.snapshot())
train2, _ = make_corpus(5203, 600, 0)
pipe.ingest(train2)
size2 = len(pipe.snapshot())
check("first ingest bytes<=1304", size1 <= 1304, str(size1))
check("second ingest bytes<=1306", size2 <= 1306, str(size2))

# ---- temp copy: every counter agrees, entries 1..64, keys back to 54 ----
pipe = tipipe.Pipeline()
train, test = make_corpus(5201, 600, 200, focus=4)
pipe.ingest(train)
pipe.query(test)
residents = pipe.cache.entries()
check("cache 1..64 residents", 1 <= len(residents) <= 64, str(len(residents)))
gaps = 0
for family, value, n, f in residents:
    stat = pipe.index.examine(family, value)
    if (n, f) != (stat["n"], stat["f"]):
        gaps += 1
check("cache counters agree", gaps == 0, "gaps=%d" % gaps)
more, _ = make_corpus(5202, 200, 0)
pipe.ingest(more)
pipe.query(test)
residents = pipe.cache.entries()
check("cache after reingest 1..64", 1 <= len(residents) <= 64, str(len(residents)))
agreements = sum(1 for family, value, n, f in residents
                 if (n, f) == (pipe.index.examine(family, value)["n"],
                               pipe.index.examine(family, value)["f"]))
check("cache after reingest all agree", agreements == len(residents),
      "%d/%d" % (agreements, len(residents)))
check("key count back to 54", pipe.index.entries() == 54,
      str(pipe.index.entries()))

# ---- cache capacity 0 and 1; stale entries not served -------------------
fresh_index = index_mod.Index()
for cap in (0, 1):
    c = cache_mod.Cache(fresh_index, capacity=cap)
    fresh_index.add({"iid": "a", "seen": 1, "value": "x", "source": "otx",
                     "tlp": "RED", "kind": "url", "confidence": 95,
                     "label": 1})
    c.store("value", "x", {"n": 1, "f": 1})
    check("cap=%d residents<=1" % cap, len(c.entries()) <= cap,
          str(len(c.entries())))
# growth invalidates old entries
idx = index_mod.Index()
c = cache_mod.Cache(idx, capacity=64)
idx.add({"iid": "a", "seen": 1, "value": "x", "source": "otx", "tlp": "RED",
         "kind": "url", "confidence": 95, "label": 1})
c.store("value", "x", {"n": 1, "f": 1})
before = c.lookup("value", "x")
idx.add({"iid": "b", "seen": 2, "value": "y", "source": "otx", "tlp": "RED",
         "kind": "url", "confidence": 95, "label": 0})
after = c.lookup("value", "y")
check("stale cache not served", before == {"n": 1, "f": 1} and after is None,
      "before=%r after=%r" % (before, after))

# ---- index snapshot round trip, order-independent bytes -----------------
train, _ = make_corpus(5205, 1000, 0)
p1 = tipipe.Pipeline()
p1.ingest(train)
data = p1.index.dump()
restored = index_mod.Index.load(data)
check("dump/load key counts", restored.entries() == p1.index.entries() == 54)
mismatch = 0
for family, value in p1.index.keys():
    if restored.examine(family, value) != p1.index.examine(family, value):
        mismatch += 1
check("dump/load counters itemwise", mismatch == 0, str(mismatch))
p2 = tipipe.Pipeline()
p2.ingest(list(reversed(train)))
check("index bytes order-independent", p1.index.dump() == p2.index.dump())
check("pipeline snapshot order-independent",
      tipipe.run(train, make_corpus(5205, 0, 1)[1])["snapshot"]
      == tipipe.run(list(reversed(train)), make_corpus(5205, 0, 1)[1])["snapshot"])

# ---- 300 malformed rows fully rejected, no state change -----------------
pipe = tipipe.Pipeline()
bad = malformed_rows(300)
result = pipe.ingest(bad)
check("300 bad rows rejected", result["rejected"] == 300, str(result["rejected"]))
check("bad rows accepted=0", result["accepted"] == 0)
check("bad rows no entries", pipe.index.entries() == 0,
      str(pipe.index.entries()))
before_bytes = len(pipe.snapshot())
pipe.ingest(bad)
check("bad rows no snapshot change", len(pipe.snapshot()) == before_bytes)

# malformed row matrix: each rejection reason on its own
reasons = {}
for row in malformed_rows(60):
    try:
        ingest.normalize_record(row)
    except ingest.Rejected as exc:
        reasons.setdefault(str(exc), 0)
        reasons[str(exc)] += 1
check("all six reason classes present",
      {"missing:value", "bad:tlp", "bad:confidence", "bad:label", "bad:kind",
       "bad:seen"} <= set(reasons), str(sorted(reasons)))
try:
    ingest.normalize_record(None)
    check("not-a-mapping refused", False)
except ingest.Rejected as exc:
    check("not-a-mapping refused", str(exc) == "not-a-mapping", str(exc))

# dirty 180-row batch ingest budget
pipe = tipipe.Pipeline()
dirty_train, _ = make_corpus(5303, 180, 0)
pipe.ingest(dirty_train)
check("dirty 180 ingest_ops<=2026",
      pipe.metrics()["ingest_ops"] <= 2026, str(pipe.metrics()["ingest_ops"]))

# bad queries skipped, do not change other verdicts
train, test = make_corpus(5401, 400, 200)
truth = truth_of(test)
base = tipipe.run(train, test, truth)
mixed_queries = malformed_rows(25) + test
mixed = tipipe.run(train, mixed_queries, truth)
check("bad queries skipped count",
      len(mixed["decisions"]) == len(test), str(len(mixed["decisions"])))
check("bad queries preserve verdicts",
      {h["iid"]: h["flag"] for h in mixed["decisions"]}
      == {h["iid"]: h["flag"] for h in base["decisions"]})
check("queries_rejected counted",
      mixed["report"]["queries_rejected"] == 25,
      str(mixed["report"]["queries_rejected"]))

# duplicate iid within one batch
dup = [make_corpus(5501, 2, 0)[0][0]] * 2
res = ingest.ingest_batch(dup)
check("duplicate iid refused", len(res["rejected"]) == 1
      and res["rejected"][0]["reason"] == "duplicate:iid", str(res["rejected"]))

# ---- row-order repeatability incl. verdicts ------------------------------
train, test = make_corpus(5205, 300, 100)
first = tipipe.run(train, test, truth)
second = tipipe.run(list(reversed(train)), test, truth)
check("replay snapshot byte-identical",
      first["snapshot"] == second["snapshot"])
check("replay verdicts identical",
      {h["iid"]: h["flag"] for h in first["decisions"]}
      == {h["iid"]: h["flag"] for h in second["decisions"]})
check("replay digest identical",
      first["report"]["digest"] == second["report"]["digest"])

# ---- 22 fields and internal consistency ----------------------------------
missing = [name for name in tipipe.report.FIELDS if name not in large["out"]["report"]]
check("22 fields present", not missing, str(missing))
r = large["out"]["report"]
check("bytes field matches snapshot",
      r["bytes"] == len(large["out"]["snapshot"]))
check("confusion sums",
      r["true_positives"] + r["false_positives"]
      + r["false_negatives"] + r["true_negatives"]
      == r["queries_answered"])
check("flagged == tp+fp", r["flagged"] == r["true_positives"] + r["false_positives"])
check("f1 consistent",
      abs(r["f1"] - 2 * r["precision"] * r["recall"]
          / (r["precision"] + r["recall"])) < 1e-12)
check("queries_answered", r["queries_answered"] == 600)

print("\n%d checks, %d failures" % (checks, len(failures)))
sys.exit(1 if failures else 0)
