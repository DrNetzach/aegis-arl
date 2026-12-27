"""Offline synthetic N4 / M4 / R2 regression pairs for the developer preview."""
import json
import unittest
from pathlib import Path

from arl6 import data, pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler, host, report, verifier

R3 = Path(__file__).resolve().parents[1] / "fixtures" / "r3"


def fixture(name):
    return json.loads((R3 / name).read_bytes())


def project(decls, predicate):
    p = fixture("project.json")
    source = (R3 / "minimal.arl").read_bytes()
    source = source.replace(b"rule check", decls.encode() + b"rule check")
    source = source.replace(b"env.flag result", predicate.encode() + b" result")
    p["modules"][0]["digest"] = data.digest(source)
    return p, {p["entry"]: source}


class StackPrefix(unittest.TestCase):
    def check_shape(self, count, tail, expected):
        items = ",".join(["1"] * count + [tail])
        p, src = project("fn g(x:i64)->i64{return x;} fn f()->bool{let a=list["
                         + items + "];return true;}\n", "f() and env.flag")
        for run in (pipeline.compile_frontend, compiler.compile_source):
            with self.subTest(entry=run.__name__, count=count, tail=tail[:20]):
                if expected is None:
                    self.assertTrue(run(data.canonical(p), src))
                    continue
                token = b"list[" if expected == "S_LIMIT" else b"g()"
                with self.assertRaises(ArlError) as caught:
                    run(data.canonical(p), src)
                self.assertEqual(caught.exception.to_dict(), dict(
                    phase="static", code=expected, path="source/0",
                    byte=src[p["entry"]].index(token), function=None, pc=None))

    def test_nested_overflow_before_bad_call(self):
        self.check_shape(256, "1 + g()", "S_LIMIT")

    def test_grouped_subtree_needs_two_slots(self):
        self.check_shape(255, "((1 + 1) + g())", "S_LIMIT")

    def test_incomplete_prefix_at_limit(self):
        self.check_shape(255, "1 + g()", "S_TYPE")

    def test_bad_call_before_later_operands(self):
        self.check_shape(256, "g() + 1", "S_TYPE")
        self.check_shape(0, "g() + 1," + ",".join(["1"] * 257), "S_TYPE")

    def test_well_typed_boundary(self):
        self.check_shape(254, "1 + g(1)", None)
        self.check_shape(255, "1 + g(1)", "S_LIMIT")


class KnownCounts(unittest.TestCase):
    def collection(self, first, second):
        p, src = project("fn f(xs:list<i64>)->bool{return true;}\n", "f(env.flag)")
        p["fields"][0].update(type="list<i64>", cap=2)
        s, q = fixture("snapshot.json"), fixture("policy.test.json")
        s["project"] = data.digest(data.canonical(p))
        q["grants"][0][2] = "list<i64>"
        row = s["rows"][0]
        s["rows"] = [dict(row, ref=ref, value=values, seen=len(values), total=len(values))
                     for ref, values in (("E0001", first), ("E0002", second))]
        v = verifier.verify(compiler.compile_source(data.canonical(p), src))
        b = host.authorize(v, data.canonical(q)).bind_snapshot(data.canonical(s))
        r = report.run_bound(b)
        self.assertEqual(r["status"], "completed")
        report.validate_report(r, bound=b)
        return v, r

    def test_different_counts_preclude_known(self):
        v, r = self.collection(["1"], ["1", "2"])
        e = r["evidence"][0]
        self.assertEqual(e["reason"], "conflict")
        self.assertEqual([row["total"] for row in e["rows"]], [1, 2])
        e["reason"] = "known"
        for context in (None, v):
            with self.subTest(verified=context is not None), self.assertRaises(report.ReportRejected):
                report.validate_report(data.canonical(r), verified=context)

    def test_equal_counts_do_not_decide_values(self):
        for a, b, reason in (([], [], "known"), (["1"], ["1"], "known"),
                             (["1"], ["2"], "conflict"), (["1","2"], ["1","2"], "known")):
            v, r = self.collection(a, b)
            self.assertEqual(r["evidence"][0]["reason"], reason)
            report.validate_report(r)
            report.validate_report(r, verified=v)

    def test_known_declared_collection_cap(self):
        v, r = self.collection([], [])
        for row in r["evidence"][0]["rows"]:
            row.update(seen=3, total=3)
        report.validate_report(r)
        with self.assertRaises(report.ReportRejected):
            report.validate_report(r, verified=v)

    def test_known_declared_scalar_cardinality(self):
        r = fixture("report.expected.json")
        v = verifier.verify(bytes.fromhex((R3 / "minimal.arlb.hex").read_text()))
        report.validate_report(r, verified=v)
        for count in (0, 2):
            r["evidence"][0]["rows"][0].update(seen=count, total=count)
            report.validate_report(r)
            with self.subTest(count=count), self.assertRaises(report.ReportRejected):
                report.validate_report(r, verified=v)

