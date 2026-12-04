#!/usr/bin/env python3
"""Reference implementation of the Evidence status computation (evidence, status computation) and the
property test of NFR-6.1. Standard library only; deterministic (seeded).

Run:  python status_ref.py [--runs N]
A "log" is abstracted to what the named queries return for one period and scope: per query a QueryResult.
The algorithm is the specification; the private server implementation must agree with it on
the vectors this script writes to status-vectors.json."""
import json
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path

STATUSES = ("evidenced", "partially_evidenced", "gap", "not_assessed", "attested", "not_applicable")


@dataclass
class QueryResult:
    supporting: int = 0          # evidence items that show the control operating
    contradicting: int = 0       # evidence items that show it not operating
    covered: int = 0             # scope units (devices, teams, servers) with at least one supporting item
    population: int = 0          # scope units that should be covered; 0 = the query has no coverage notion


@dataclass
class Requirement:
    query: str
    role: str = "supports"       # supports | contradicts
    min_items: int = 1
    coverage_pct: int = 0        # 0 = no coverage threshold for this requirement


@dataclass
class Control:
    id: str
    requirements: list = field(default_factory=list)
    attested: bool = False       # a valid manual attestation exists for the period
    excluded: bool = False       # a reviewer marked it not applicable, with a reason


def compute(control: Control, results: dict) -> dict:
    """Total function: every input yields exactly one status. Steps are numbered as in evidence."""
    # 1. An exclusion decides, whatever the log says (counted separately, with the reviewer's reason).
    if control.excluded:
        return {"status": "not_applicable", "item_count": 0, "coverage_pct": None}
    met, unmet, items, contradicting, below_threshold = 0, 0, 0, 0, False
    cov_num, cov_den = 0, 0
    # 2. Evaluate each requirement against the result of its query. A missing result is an empty result.
    for req in control.requirements:
        r = results.get(req.query, QueryResult())
        if req.role == "contradicts":
            # a contradicting requirement contributes contradicting items only; it is never "met"
            contradicting += r.supporting + r.contradicting
            items += r.supporting + r.contradicting
            continue
        contradicting += r.contradicting
        items += r.supporting + r.contradicting
        if r.supporting >= req.min_items:
            met += 1
            if req.coverage_pct and r.population > 0:
                cov_num += r.covered
                cov_den += r.population
                if r.covered * 100 < req.coverage_pct * r.population:
                    below_threshold = True
            elif req.coverage_pct and r.population == 0:
                below_threshold = True          # a threshold with an unknown population is never satisfied
        else:
            unmet += 1
    coverage = (cov_num * 100 // cov_den) if cov_den else None
    # 3. No evidence item at all: nothing is known. Attestation is the only other possible outcome.
    if items == 0:
        return {"status": "attested" if control.attested else "not_assessed", "item_count": 0, "coverage_pct": None}
    # 4. Any contradicting item: the log shows the control not operating.
    if contradicting > 0:
        return {"status": "gap", "item_count": items, "coverage_pct": coverage}
    # 5. Every supporting requirement met and coverage at or above each threshold.
    supports = met + unmet
    if supports > 0 and unmet == 0 and not below_threshold:
        return {"status": "evidenced", "item_count": items, "coverage_pct": coverage}
    # 6. At least one requirement met (some not met, or coverage below a threshold).
    if met > 0:
        return {"status": "partially_evidenced", "item_count": items, "coverage_pct": coverage}
    # 7. Items exist but no requirement is met (too few items): still nothing shown either way.
    return {"status": "not_assessed", "item_count": items, "coverage_pct": coverage}


def random_case(rng):
    queries = [f"q.t.q{i}/v1" for i in range(rng.randint(0, 6))]
    reqs = [Requirement(q, rng.choice(["supports", "supports", "supports", "contradicts"]), rng.choice([1, 1, 1, 2, 5]),
                        rng.choice([0, 0, 50, 90, 100])) for q in queries if rng.random() < 0.85]
    control = Control("C-%d" % rng.randint(1, 999), reqs, attested=rng.random() < 0.15, excluded=rng.random() < 0.05)
    results = {}
    shape = rng.random()
    for q in queries:
        if shape < 0.25:
            continue                                            # empty log
        if rng.random() < 0.3:
            continue                                            # query returned nothing
        pop = rng.choice([0, 0, 1, 10, 30, 300])
        results[q] = QueryResult(supporting=rng.choice([0, 0, 1, 1, 3, 50]), contradicting=rng.choice([0, 0, 0, 0, 1, 4]),
                                 covered=rng.randint(0, pop) if pop else 0, population=pop)
    return control, results


def main():
    runs = int(sys.argv[sys.argv.index("--runs") + 1]) if "--runs" in sys.argv else 20000
    rng = random.Random(20261122)
    seen = {s: 0 for s in STATUSES}
    vectors = []
    for i in range(runs):
        control, results = random_case(rng)
        out = compute(control, results)
        st = out["status"]
        assert st in STATUSES
        seen[st] += 1
        items = sum(r.supporting + r.contradicting for q, r in results.items() if any(x.query == q for x in control.requirements))
        # NFR-6.1: no control without at least one evidence item is ever evidenced or partially evidenced
        assert not (items == 0 and st in ("evidenced", "partially_evidenced")), (control, results, out)
        assert out["item_count"] == (0 if control.excluded else items)
        # the same property as the database CHECK constraint on evidence_results
        assert st not in ("evidenced", "partially_evidenced") or out["item_count"] > 0
        # an empty log: not_assessed, unless a person attested or excluded
        if not results:
            assert st == ("not_applicable" if control.excluded else "attested" if control.attested else "not_assessed")
        # attestation never produces or upgrades to evidenced
        if st == "attested":
            assert items == 0
        # a contradicting item is never hidden
        contra = sum((r.contradicting if x.role == "supports" else r.supporting + r.contradicting)
                     for x in control.requirements for q, r in results.items() if q == x.query)
        if contra > 0 and not control.excluded:
            assert st == "gap", (control, results, out)
        # determinism
        assert compute(control, results) == out
        if i < 40:
            vectors.append({"control": {"id": control.id, "attested": control.attested, "excluded": control.excluded,
                                        "requirements": [vars(r) for r in control.requirements]},
                            "results": {q: vars(r) for q, r in results.items()}, "expect": out})
    # an empty log renders every control not_assessed (no attestation, no exclusion)
    for n in range(0, 8):
        c = Control("E-%d" % n, [Requirement("q.t.q%d/v1" % k) for k in range(n)])
        assert compute(c, {})["status"] == "not_assessed"
    # the decision table of evidence, row by row
    R, Q = Requirement, QueryResult
    table = [
        ("no requirement, no items", Control("T1"), {}, "not_assessed"),
        ("no items, attested", Control("T2", [R("a")], attested=True), {}, "attested"),
        ("excluded, although evidenced", Control("T3", [R("a")], excluded=True), {"a": Q(5)}, "not_applicable"),
        ("all met, no threshold", Control("T4", [R("a"), R("b")]), {"a": Q(3), "b": Q(1)}, "evidenced"),
        ("all met, coverage 100 of 100", Control("T5", [R("a", coverage_pct=90)]), {"a": Q(30, 0, 30, 30)}, "evidenced"),
        ("all met, coverage 26 of 30 below 90", Control("T6", [R("a", coverage_pct=90)]), {"a": Q(26, 0, 26, 30)}, "partially_evidenced"),
        ("one of two met", Control("T7", [R("a"), R("b")]), {"a": Q(3)}, "partially_evidenced"),
        ("met, but a contradicting item", Control("T8", [R("a")]), {"a": Q(26, 4, 26, 30)}, "gap"),
        ("contradicts-requirement returns items", Control("T9", [R("a"), R("x", "contradicts")]), {"a": Q(9), "x": Q(2)}, "gap"),
        ("contradicts-requirement empty", Control("T10", [R("a"), R("x", "contradicts")]), {"a": Q(9)}, "evidenced"),
        ("only a contradicts-requirement, empty", Control("T11", [R("x", "contradicts")]), {}, "not_assessed"),
        ("items below min_items", Control("T12", [R("a", min_items=5)]), {"a": Q(2)}, "not_assessed"),
        ("evidenced and attested", Control("T13", [R("a")], attested=True), {"a": Q(2)}, "evidenced"),
        ("threshold with unknown population", Control("T14", [R("a", coverage_pct=90)]), {"a": Q(4, 0, 0, 0)}, "partially_evidenced"),
    ]
    for name, c, res, want in table:
        got = compute(c, res)["status"]
        assert got == want, (name, got, want)
        vectors.append({"name": name, "control": {"id": c.id, "attested": c.attested, "excluded": c.excluded,
                                                  "requirements": [vars(r) for r in c.requirements]},
                        "results": {q: vars(r) for q, r in res.items()}, "expect": compute(c, res)})
    Path(__file__).with_name("status-vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")
    print(f"{runs} random cases: NFR-6.1 property held in all; statuses seen: {seen}")
    print(f"decision table: {len(table)} rows as specified; empty log: all not_assessed; vectors written: {len(vectors)}")


if __name__ == "__main__":
    main()
