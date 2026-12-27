"""M3/M4 and R2: enumerate possible reasons, then exercise all public contexts."""
import itertools
import json
from copy import deepcopy
from pathlib import Path
import unittest

from arl6 import data
from arl6.g2 import compiler, host, report, verifier

R = Path(__file__).resolve().parents[1] / "fixtures" / "r3"


def fixture(name):
    return json.loads((R / name).read_bytes())


def honest(kind, cap, values, age=0, extra=None, second=False):
    p, q, s = (fixture(x) for x in ("project.json", "policy.test.json", "snapshot.json"))
    source = (R / "minimal.arl").read_text()
    source = source.replace("rule check", f"fn f(x:{kind})->bool{{return true;}}\nrule check")
    source = source.replace("env.flag result", "f(env.flag) result")
    p["fields"][0].update(type=kind, cap=cap, max_age_ms="10")
    q["grants"][0][2] = kind
    row = s["rows"][0]
    rows = []
    for i, x in enumerate(values, 1):
        count = len(x) if isinstance(x, list) else 1
        rows.append(dict(row, ref=f"E{i:04d}", value=x, seen=count, total=count))
    if extra:
        rows.append(dict(row, ref="E0100", state=extra, value=None, seen=0, total=None))
    if second:
        source = source.replace("f(env.flag) result", "f(env.flag) and env.zz result")
        source = source.replace("[env.flag]", "[env.flag, env.zz]")
        p["fields"].append(dict(p["fields"][0], key="zz", type="bool", cap=None))
        grant = q["grants"][0].copy()
        grant[1:3] = ["zz", "bool"]
        q["grants"].append(grant)
        rows.append(dict(row, ref="E0101", key="zz"))
    src = source.encode()
    p["modules"][0]["digest"] = data.digest(src)
    raw = data.canonical(p)
    s.update(rows=rows, as_of_ms=str(1000 + age), project=data.digest(raw))
    v = verifier.verify(compiler.compile_source(raw, {p["entry"]: src}))
    b = host.authorize(v, data.canonical(q)).bind_snapshot(data.canonical(s))
    r = report.run_bound(b)
    for ctx in ({}, {"verified": v}, {"bound": b}):
        report.validate_report(data.canonical(r), **ctx)
    return r, v, b


class PublicEvidence(unittest.TestCase):
    def check(self, case, detached, verified):
        r, v, b = case
        for ctx, allowed in (({}, detached), ({"verified": v}, verified), ({"bound": b}, False)):
            with self.subTest(mode=next(iter(ctx), "detached")):
                if allowed:
                    report.validate_report(data.canonical(r), **ctx)
                else:
                    with self.assertRaises(report.ReportRejected):
                        report.validate_report(data.canonical(r), **ctx)

    def test_age_and_unavailable_boundaries(self):
        for age, extra, claimed, detached in (
            (0, None, "stale", False), (5, None, "stale", True),
            (10, None, "stale", True), (11, None, "known", True),
            (11, "unknown", "unavailable", True), (10, "unsupported", "stale", True)
        ):
            case = honest("list<i64>", 2, [["1"]], age, extra)
            case[0]["evidence"][0]["reason"] = claimed
            self.check(case, detached, False)

    def test_singleton_and_non_singleton_domains(self):
        for ty, cap, value, detached, verified in (
            ("list<i64>", 2, [], False, False),
            ("set<bool>", 3, [False, True], True, False),
            ("set<bool>", 3, [True], True, True),
            ("list<bool>", 2, [True, True], True, True),
            ("map<bool,i64>", 3, [[False, "0"], [True, "1"]], True, True),
            ("string", 0, "", True, False), ("bytes", 0, "", True, False),
            ("string", 1, "", True, True), ("bytes", 1, "00", True, True),
            ("bool", None, True, True, True)
        ):
            with self.subTest(ty=ty, cap=cap):
                case = honest(ty, cap, [value, value], 11)
                case[0]["evidence"][0]["reason"] = "conflict"
                self.check(case, detached, verified)

    def test_declared_counts_even_on_stale_or_conflict(self):
        for ty, cap, value, count in (("list<i64>", 2, [], 3), ("bool", None, True, 2),
                                     ("set<bool>", 3, [], 3), ("map<bool,i64>", 3, [], 3)):
            for extra in (None, "conflict"):
                case = honest(ty, cap, [value], 11, extra)
                case[0]["evidence"][0]["rows"][0].update(seen=count, total=count)
                self.check(case, True, False)

    def test_distinct_sources_and_membership(self):
        for n in (8, 9):
            case = honest("list<i64>", 2, [[]] * n)
            for i, row in enumerate(case[0]["evidence"][0]["rows"]):
                row["source"] = f"fixture.s{i}"
            self.check(case, n == 8, False)

    def test_partial_caps_and_type(self):
        for seen, total in ((2, None), (1, 2), (3, None), (2, 3)):
            case = honest("list<i64>", 2, [], extra="partial")
            case[0]["evidence"][0]["rows"][0].update(seen=seen, total=total)
            self.check(case, True, seen <= 2 and (total is None or total <= 2))
        r, _, _ = honest("list<i64>", 2, [], extra="partial")
        scalar, v, b = honest("bool", None, [True])
        r["identity"] = scalar["identity"]
        self.check((r, v, b), True, False)
        # A partial row has no value. M4 uses the declared cap only.
        case = honest("set<bool>", 3, [], extra="partial")
        case[0]["evidence"][0]["rows"][0].update(seen=2, total=3)
        self.check(case, True, True)

    def test_partial_is_local_and_all_rows_are_checked(self):
        case = honest("list<i64>", 2, [[], ["1"]], 11, "partial", second=True)
        r, v, b = case
        self.assertEqual([e["reason"] for e in r["evidence"]], ["partial", "stale"])
        self.assertEqual(r["diagnostic"]["code"], "I_PARTIAL")
        for k, update in ((0, dict(source="fixture.other")), (0, dict(total=3, seen=3)),
                          (1, dict(source="fixture.other")), (1, dict(seen=2, total=2))):
            changed = deepcopy(r)
            changed["evidence"][k]["rows"][0].update(update)
            self.check((changed, v, b), True, False)
        r["evidence"][1]["reason"] = "known"
        self.check(case, True, False)


class PossibleReasons(unittest.TestCase):
    def test_finite_witness_matrix(self):
        # Generate actual equality classes of small hidden lists. For each row
        # shape collect all outcomes from concrete values and cutoffs, then
        # compare sets, never treating one witness as the entire possibility.
        options = [(0, 0), (1, 0), (1, 1), (1, 2), (2, 1), "unknown",
                   "unsupported", "not_configured", "stale", "conflict", "partial"]
        checked = 0
        for length in range(4):
            for shapes in itertools.combinations_with_replacement(options, length):
                rows, choices = [], []
                for n, shape in enumerate(shapes):
                    obs = isinstance(shape, tuple)
                    size, age = shape if obs else (0, 2)
                    rows.append(dict(source="fixture.alpha", ref=f"E{n+1:04d}",
                                     observed_at_ms=str(2-age), seen=size, total=size if obs else None,
                                     state="observed" if obs else shape))
                    choices.append([tuple([a] * size) for a in (0, 1)] if obs else [None])
                union = set()
                for cutoff in range(3):
                    allowed = set()
                    for hidden in itertools.product(*choices):
                        values = [v for v in hidden if v is not None]
                        if not shapes:
                            reason = "missing"
                        elif "partial" in shapes:
                            reason = "partial"
                        elif "conflict" in shapes or len(set(values)) > 1:
                            reason = "conflict"
                        elif "stale" in shapes or any(isinstance(s, tuple) and s[1] > cutoff for s in shapes):
                            reason = "stale"
                        elif None in hidden:
                            reason = "unavailable"
                        else:
                            reason = "known"
                        allowed.add(reason)
                    field = dict(type="list<i64>", cap=2, max_age_ms=str(cutoff), sources=["fixture.alpha"])
                    self.assertEqual(report._evidence_reasons(rows, 2, field), allowed, (shapes, cutoff))
                    union.update(allowed)
                self.assertEqual(report._evidence_reasons(rows, 2, None), union, shapes)
                checked += 1
        self.assertEqual(checked, 364)

    def test_unsigned_age_extreme_and_order(self):
        hi = 2**64 - 1
        rows = [dict(source="fixture.alpha", observed_at_ms=t, state="observed", seen=1, total=1)
                for t in ("0", str(hi))]
        for age, result in ((hi, "known"), (hi-1, "stale")):
            field = dict(type="bool", cap=None, sources=["fixture.alpha"], max_age_ms=str(age))
            for ordered in (rows, rows[::-1]):
                self.assertEqual(report._evidence_reasons(ordered, hi, field), {result, "conflict"})

