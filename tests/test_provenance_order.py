"""Provenance whose events cannot have happened: derivation cycles and impossible times.

The oracle is a different algorithm: all-pairs longest paths over every event of the graph (difference
constraints), against which the linear pass of the tool is compared on random graphs.
"""
from __future__ import annotations

import importlib
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
pv = importlib.import_module("provenance_validate")
at = importlib.import_module("ark_time")
CYCLE, ORDER, TIME = "NEG.PROV.DERIVATION_CYCLE", "NEG.PROV.TIME_ORDER", "NEG.PROV.INVALID_TIME"


def _stamp(hour):
    return None if hour is None else f"2026-12-26T{hour:02d}:00:00Z"


def _doc(entities, activities, edges):
    return {
        "entities": [{"id": e, "kind": "file"} for e in entities],
        "activities": [{"id": a, "kind": "step", "start_utc": _stamp(s), "end_utc": _stamp(e)}
                       for a, (s, e) in activities.items()],
        "agents": [{"id": "agent", "kind": "tool"}],
        "edges": [{"type": t, "src": s, "dst": d} for t, s, d in edges]
        + [{"type": "wasAssociatedWith", "src": a, "dst": "agent"} for a in activities],
    }


def _oracle(entities, activities, edges):
    """(derivation cycle, impossible times) by longest paths; weight = number of strict steps."""
    events = [("start", a) for a in activities] + [("end", a) for a in activities] + [("gen", e) for e in entities]
    after = {(x, y): None for x in events for y in events}

    def put(x, y, strict):
        after[x, y] = max(after[x, y] or 0, strict)

    for a in activities:
        put(("start", a), ("end", a), 0)
    for kind, src, dst in edges:
        if kind == "wasGeneratedBy":
            put(("start", dst), ("gen", src), 0)
            put(("gen", src), ("end", dst), 0)
        elif kind == "used":
            put(("gen", dst), ("end", src), 0)
        elif kind == "wasDerivedFrom":
            put(("gen", dst), ("gen", src), 1)
    for k in events:
        for x in events:
            for y in events:
                if after[x, k] is not None and after[k, y] is not None:
                    after[x, y] = max(after[x, y] or 0, min(1, after[x, k] + after[k, y]))
    cycle = any(after[x, x] for x in events)
    times = {("start", a): s for a, (s, _) in activities.items()} | {("end", a): e for a, (_, e) in activities.items()}
    timed = [x for x in events if times.get(x) is not None]
    broken = any(after[x, y] is not None and (times[x] > times[y] or times[x] == times[y] and after[x, y])
                 for x in timed for y in timed if x != y)
    return cycle, broken


def test_the_linear_pass_decides_like_longest_paths():
    rng, seen = random.Random(1), {}
    for _ in range(3000):
        entities = [f"e{i}" for i in range(rng.randrange(1, 6))]
        activities = {f"a{i}": tuple(rng.choice([None, *range(6)]) for _ in "se") for i in range(rng.randrange(1, 5))}
        edges = [("wasGeneratedBy", e, rng.choice(list(activities))) for e in entities]
        edges += [("used", rng.choice(list(activities)), rng.choice(entities)) for _ in range(rng.randrange(4))]
        edges += [("wasDerivedFrom", rng.choice(entities), rng.choice(entities)) for _ in range(rng.randrange(4))]
        negs = pv.validate_prov_min(_doc(entities, activities, edges))
        cycle, broken = _oracle(entities, activities, edges)
        assert (CYCLE in negs) == cycle
        if not cycle:  # behind a cycle no order exists, and the cycle is the finding
            assert (ORDER in negs) == broken, (activities, edges)
        assert set(negs) <= {CYCLE, ORDER}
        seen[cycle, broken] = seen.get((cycle, broken), 0) + 1
    assert len(seen) == 4 and min(seen.values()) > 100, seen


def test_valid_under_prov_and_not_a_finding():
    """An activity may use what it generated, generation and use may coincide, two activities may feed each other."""
    edges = [("wasGeneratedBy", "x", "a"), ("wasGeneratedBy", "y", "b"), ("used", "a", "y"), ("used", "b", "x"), ("used", "a", "x")]
    assert pv.validate_prov_min(_doc(["x", "y"], {"a": (1, 3), "b": (2, 4)}, edges)) == []
    assert pv.validate_prov_min(_doc(["x", "y"], {"a": (1, 2), "b": (2, 4)}, edges)) == []
    touching = [("wasGeneratedBy", "x", "a"), ("wasGeneratedBy", "y", "b"), ("used", "b", "x")]
    assert pv.validate_prov_min(_doc(["x", "y"], {"a": (5, 6), "b": (4, 5)}, touching)) == []
    # Derived: strictly later, so the same instant is not enough.
    assert pv.validate_prov_min(_doc(["x", "y"], {"a": (5, 6), "b": (4, 5)}, [*touching, ("wasDerivedFrom", "y", "x")])) == [ORDER]


def test_the_verdict_on_an_ambiguous_id_does_not_depend_on_array_order():
    """Start against end is asked per node; times of an id with two owners decide nothing else."""
    def neg(*activities):
        doc = _doc(["e"], {}, [("wasGeneratedBy", "e", "a"), ("wasAssociatedWith", "a", "agent")])
        doc["activities"] = [{**a, "kind": "step"} for a in activities]
        return pv.validate_prov_min(doc)
    good, bad = ({"id": "a", "start_utc": _stamp(s), "end_utc": _stamp(e)} for s, e in ((1, 2), (4, 3)))
    assert neg(good, bad) == neg(bad, good) == ["NEG.PROV.DUPLICATE_ID", "NEG.PROV.TIME_ORDER"]
    # Two nodes without an id are two activities, not one that starts at 5 and ends at 4.
    assert neg({"id": "a"}, {"start_utc": _stamp(5)}, {"end_utc": _stamp(4)}) == ["NEG.PROV.MISSING_ID"]
    assert neg({"id": "a"}, {"start_utc": _stamp(5), "end_utc": _stamp(4)}, {"start_utc": _stamp(1)}) == [
        "NEG.PROV.MISSING_ID", "NEG.PROV.TIME_ORDER"]
    # Neither owner of "a" can be the one that used "e" before it was generated.
    doc = _doc(["e"], {"g": (5, 6), "a": (1, 2)}, [("wasGeneratedBy", "e", "g"), ("used", "a", "e")])
    assert pv.validate_prov_min(doc) == ["NEG.PROV.TIME_ORDER"]
    doc["activities"].append({"id": "a", "kind": "step"})
    assert pv.validate_prov_min(doc) == ["NEG.PROV.DUPLICATE_ID"]


def test_a_long_derivation_chain_is_linear_and_needs_no_recursion():
    n = 20000
    entities = [f"e{i}" for i in range(n)]
    edges = [("wasGeneratedBy", e, "a") for e in entities] + [("wasDerivedFrom", f"e{i + 1}", f"e{i}") for i in range(n - 1)]
    assert pv.validate_prov_min(_doc(entities, {"a": (1, 2)}, edges)) == []
    assert pv.validate_prov_min(_doc(entities, {"a": (1, 2)}, [*edges, ("wasDerivedFrom", "e0", f"e{n - 1}")])) == [CYCLE]


@pytest.mark.parametrize("value", ["2026-02-29T00:00:00Z", "2026-12-26", "2026-12-26T10:00:00", "", 5, True, [], {}])
@pytest.mark.parametrize("member", ["start_utc", "end_utc"])
def test_a_declared_time_that_is_none(member, value):
    doc = _doc(["x"], {"a": (None, None)}, [("wasGeneratedBy", "x", "a")])
    doc["activities"][0][member] = value
    assert pv.validate_prov_min(doc) == [TIME]


@pytest.mark.parametrize("early, late", [
    ("2026-12-26T10:00:00.1234567Z", "2026-12-26T10:00:00.1234568Z"),  # datetime keeps six digits
    ("2026-12-26T10:00:00.09Z", "2026-12-26T10:00:00.1Z"),
    ("2026-12-26T10:00:00Z", "2026-12-26T10:00:00." + "0" * 6000 + "1Z"),  # above the digit limit of int()
    ("2026-12-26T12:00:00+02:00", "2026-12-26T09:00:00-01:30"),
    ("0001-01-01T00:00:00+23:59", "0001-01-01T00:00:00Z"),
    ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59-23:59"),
])
def test_instants_order_exactly(early, late):
    assert at.instant(early) < at.instant(late) and not at.instant(late) < at.instant(early)


def test_instants_that_are_the_same():
    same = ["2026-12-26T10:00:00Z", "2026-12-26t10:00:00.000z", "2026-12-26T12:30:00+02:30", "2026-12-26T10:00:00-00:00"]
    assert len({at.instant(text) for text in same}) == 1
