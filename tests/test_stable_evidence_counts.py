"""M4/R2: a different observed size proves conflict without seeing values."""
import json
from pathlib import Path
import unittest

from arl6 import data
from arl6.g2 import compiler, host, report, verifier

R3 = Path(__file__).resolve().parents[1] / "fixtures" / "r3"


def fixture(name):
    return json.loads((R3 / name).read_bytes())


class EvidenceCounts(unittest.TestCase):
    def sample(self, values, expected, *, age=10, extra=None):
        project = fixture("project.json")
        project["fields"][0].update(type="list<i64>", cap=2, max_age_ms="10")
        source = (R3 / "minimal.arl").read_bytes()
        source = source.replace(b"rule check", b"fn f(xs:list<i64>)->bool{return true;}\nrule check")
        source = source.replace(b"env.flag result", b"f(env.flag) result")
        project["modules"][0]["digest"] = data.digest(source)
        p = data.canonical(project)
        v = verifier.verify(compiler.compile_source(p, {project["entry"]: source}))
        policy = fixture("policy.test.json")
        policy["grants"][0][2] = "list<i64>"
        snap = fixture("snapshot.json")
        snap.update(project=data.digest(p), as_of_ms=str(1000 + age))
        row = snap["rows"][0]
        snap["rows"] = [dict(row, ref=f"E{i:04d}", value=x, seen=len(x), total=len(x))
                        for i, x in enumerate(values, 1)]
        if extra:
            snap["rows"].append(dict(row, ref="E0009", state=extra, value=None,
                                     seen=0, total=2 if extra == "partial" else None))
        b = host.authorize(v, data.canonical(policy)).bind_snapshot(data.canonical(snap))
        r = report.run_bound(b)
        self.assertEqual(r["evidence"][0]["reason"], expected)
        if expected == "partial":
            self.assertEqual((r["diagnostic"]["code"], r["rules"]), ("I_PARTIAL", []))
        else:
            self.assertEqual(r["status"], "completed")
        for ctx in ({}, {"verified": v}, {"bound": b}):
            report.validate_report(data.canonical(r), **ctx)
        return r, v, b

    def reject_reason(self, sample, reason):
        r, v, b = sample
        r["evidence"][0]["reason"] = reason
        raw = data.canonical(r)
        # First check the full projection independently of both limited paths.
        with self.assertRaises(report.ReportRejected):
            report.validate_report(raw, bound=b)
        for ctx in ({}, {"verified": v}):
            with self.subTest(context="verified" if ctx else "detached", reason=reason):
                with self.assertRaises(report.ReportRejected):
                    report.validate_report(raw, **ctx)

    def test_fresh_distinct_counts_preclude_stale(self):
        case = self.sample([["1"], ["1", "2"]], "conflict", age=9)
        self.assertEqual([x["total"] for x in case[0]["evidence"][0]["rows"]], [1, 2])
        self.reject_reason(case, "stale")

    def test_expired_observations_still_conflict(self):
        self.reject_reason(self.sample([["1", "2"], ["1"]], "conflict", age=11), "stale")

    def test_explicit_stale_does_not_hide_conflict(self):
        self.reject_reason(self.sample([[], [], ["1"]], "conflict", extra="stale"), "stale")

    def test_unavailable_does_not_hide_conflict(self):
        self.reject_reason(self.sample([["1"], []], "conflict", extra="unknown"), "unavailable")

    def test_partial_retains_precedence(self):
        self.sample([["1"], ["1", "2"]], "partial", extra="partial")

    def test_equal_counts_and_explicit_states(self):
        self.sample([[], []], "known")
        self.sample([["1"], ["1"]], "stale", age=11)
        self.sample([["1"], ["1"]], "stale", extra="stale")
        self.sample([["1"], ["1"]], "unavailable", extra="unknown")
        self.sample([["1"], ["2"]], "conflict")

    def test_equal_sizes_cannot_recover_hidden_values(self):
        # Different expired values conflict; equal expired values could be stale.
        r, v, b = self.sample([["1"], ["2"]], "conflict", age=11)
        r["evidence"][0]["reason"] = "stale"
        raw = data.canonical(r)
        report.validate_report(raw)
        report.validate_report(raw, verified=v)
        with self.assertRaises(report.ReportRejected):
            report.validate_report(raw, bound=b)

