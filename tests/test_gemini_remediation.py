"""Targeted synthetic regressions for Gemini independent audit remediation.

Short, isolated, cross-platform tests using only synthetic fixtures and system
temporary directories. Does not touch network, hardware, live data, or locked
external crypto binaries (crypto transport error-classification and loader
commit-interrupt state machines use narrow local stubs where native binaries
are unavailable).
"""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import (
    cli as g2_cli,
    compiler,
    host,
    meter,
    replay,
    report,
    supervisor,
    verifier,
    verify_tables,
    vm,
)
from arl6.g3 import (
    cli as g3_cli,
    crypto,
    loader,
    package,
    trust,
    trust_store,
)

ROOT = Path(__file__).resolve().parents[1]
R3 = ROOT / "fixtures" / "r3"
ART = bytes.fromhex((R3 / "minimal.arlb.hex").read_text(encoding="ascii"))


def _raw(name):
    return (R3 / name).read_bytes()


def _obj(name):
    return json.loads(_raw(name))


class _SyntheticKey:
    """In-memory stub key purely for driving P5 state machine without native libs."""

    def __init__(self, tag):
        self.public_key = hashlib.sha256(tag).digest() * 61  # 1952 bytes
        self.kid = hashlib.sha256(self.public_key).digest()


def _stub_sign(key, msg, ctx):
    mac = hashlib.sha256(b"stub|" + key.public_key + b"|" + ctx + b"|" + msg).digest()
    return (mac * 104)[: trust.SIG_SIZE]


def _stub_verify(raw_pk, sig, msg, ctx):
    mac = hashlib.sha256(b"stub|" + raw_pk + b"|" + ctx + b"|" + msg).digest()
    return sig == (mac * 104)[: trust.SIG_SIZE]


class RemediationRegressions(unittest.TestCase):
    # --- P0-1: loader/package commit-phase I_TIME / I_HOST convergence ---

    def test_p0_1_package_as_phase_normalizes_report_interrupts(self):
        for code in ("I_TIME", "I_HOST"):
            with self.subTest(code=code, phase="report"):
                with self.assertRaises(ArlError) as cm:
                    package._as_phase(ArlError(code, "trust", "package/trust/store"), "report")
                self.assertEqual((cm.exception.code, cm.exception.phase, cm.exception.path),
                                 (code, "report", "report"))
            with self.subTest(code=code, phase="authorize"):
                with self.assertRaises(ArlError) as cm:
                    package._as_phase(ArlError(code, "trust", "package/trust/store"), "authorize")
                self.assertEqual((cm.exception.code, cm.exception.phase, cm.exception.path),
                                 (code, "trust", "package/trust/store"))

    def test_p0_1_loader_evaluate_commit_interrupt_current_and_historical(self):
        root_key = _SyntheticKey(b"p0-1-root")
        signer_key = _SyntheticKey(b"p0-1-signer")
        cfg = trust.TrustConfig(
            root_public=root_key.public_key,
            publishers=frozenset({"lab"}),
            max_offline_age_ms=1200,
            max_key_lifetime_ms=5000,
            test_lab=True,
        )
        body = _obj("trust.empty.json")
        body["root"] = data.digest(root_key.public_key)
        body["keys"] = [{
            "kid": data.digest(signer_key.public_key),
            "subject": "lab",
            "use": "sign",
            "public": signer_key.public_key.hex(),
            "from_ms": "800",
            "until_ms": "3000",
        }]
        manifest = _obj("manifest.unsigned.json")
        manifest["signer"] = data.digest(signer_key.public_key)
        policy = _raw("policy.test.json")
        snapshot = _raw("snapshot.json")

        with patch.object(crypto, "sign", side_effect=_stub_sign), \
             patch.object(crypto, "verify", side_effect=_stub_verify), \
             tempfile.TemporaryDirectory(prefix="arl6-p01-") as tmp:
            tr = trust.create_art1(body, root_key, test_lab=True)
            wire = package.create_plain(manifest, ART, signer_key, test_lab=True)
            view = trust.parse_art1(tr, cfg, 1010)

            for route in ("current", "historical"):
                # Positive control first
                store_ok = trust_store.TrustStore.create(
                    Path(tmp) / f"{route}_ok.json", cfg, trust_store.LabWitness()
                )
                store_ok.accept(tr, now_ms=1010)
                auth_ok = loader.LabAuthority(1010, test_lab=True)
                perm_ok = auth_ok.permit(
                    transport_id=data.digest(wire),
                    policy_id=data.digest(policy),
                    route=route,
                    expires_ms=2000,
                )
                extra = {}
                if route == "historical":
                    extra = dict(
                        archived_art1=tr,
                        archive_config=cfg,
                        archived_now_ms=1010,
                        historical_authorization=package.HistoricalAuthorization(
                            data.digest(wire), view.digest, 1010, 2000
                        ),
                    )
                env_ok = loader.evaluate(
                    wire, policy, snapshot,
                    authority=auth_ok, permit=perm_ok, store=store_ok,
                    route=route, test_lab=True, **extra
                )
                loader.validate_envelope(env_ok)
                self.assertTrue(env_ok["lab_committed"])
                self.assertEqual(auth_ok.commits, 1)

                # Commit-phase I_TIME and I_HOST must converge to minimal failure envelope
                for code in ("I_TIME", "I_HOST"):
                    with self.subTest(route=route, code=code):
                        store = trust_store.TrustStore.create(
                            Path(tmp) / f"{route}_{code}.json", cfg, trust_store.LabWitness()
                        )
                        store.accept(tr, now_ms=1010)
                        authority = loader.LabAuthority(1010, test_lab=True)
                        permit = authority.permit(
                            transport_id=data.digest(wire),
                            policy_id=data.digest(policy),
                            route=route,
                            expires_ms=2000,
                        )
                        armed = [False]

                        class _TripGuard:
                            def step(self, count=1, *, phase="verify", path="project"):
                                if armed[0]:
                                    raise ArlError(code, phase, path)

                            def bind_project_deadline(self, absolute_ns):
                                pass

                        env = loader.evaluate(
                            wire, policy, snapshot,
                            authority=authority, permit=permit, store=store,
                            route=route, test_lab=True, guard=_TripGuard(),
                            before_commit=lambda: armed.__setitem__(0, True),
                            **extra,
                        )
                        loader.validate_envelope(env)
                        self.assertFalse(env["lab_committed"])
                        self.assertEqual(authority.commits, 0)
                        self.assertIsNone(env["release_identity"])
                        rep = env["test_report"]
                        self.assertEqual(rep["status"], "incomplete")
                        self.assertEqual(rep["overall"], "unknown")
                        self.assertEqual(rep["scope"], "none")
                        self.assertIsNone(rep["identity"])
                        self.assertEqual(rep["rules"], [])
                        self.assertEqual(rep["evidence"], [])
                        self.assertEqual(rep["diagnostic"]["code"], code)
                        self.assertEqual(rep["diagnostic"]["phase"], "report")
                        self.assertEqual(rep["diagnostic"]["path"], "report")
                        self.assertEqual((rep["resources"]["work"], rep["resources"]["memory"]), ("57", "7511"))

    # --- P0-2: g2 replay worker must not swallow supervisor I_HOST / I_TIME ---

    def test_p0_2_replay_worker_preserves_supervisor_interrupts(self):
        with tempfile.TemporaryDirectory(prefix="arl6-p02-") as tmp:
            d = Path(tmp)
            p_bytes = _raw("project.json")
            pol_bytes = _raw("policy.test.json")
            snap_bytes = _raw("snapshot.json")
            b = host.authorize(verifier.verify(ART), pol_bytes).bind_snapshot(snap_bytes)
            rep_bytes = report.bytes_report(report.run_bound(b))
            idx_bytes = data.canonical(replay.create_index(rep_bytes, p_bytes, ART, snap_bytes, pol_bytes))
            perm_bytes = data.canonical({
                "mode": "test",
                "recipient": "local-review",
                "purpose": "offline-replay",
                "index": data.digest(idx_bytes),
                "expires_ms": "2020",
                "allow_snapshot": True,
            })
            bad_perm_bytes = data.canonical({
                "mode": "test",
                "recipient": "other-reviewer",
                "purpose": "offline-replay",
                "index": data.digest(idx_bytes),
                "expires_ms": "2020",
                "allow_snapshot": True,
            })
            paths = {}
            for name, content in (
                ("project.json", p_bytes),
                ("artifact.arlb", ART),
                ("report.json", rep_bytes),
                ("policy.json", pol_bytes),
                ("snapshot.json", snap_bytes),
                ("index.json", idx_bytes),
                ("permit.json", perm_bytes),
                ("bad_permit.json", bad_perm_bytes),
            ):
                fp = d / name
                fp.write_bytes(content)
                paths[name] = str(fp)

            req = data.canonical({
                "command": "replay",
                "index": paths["index.json"],
                "permit": paths["permit.json"],
                "decision_ms": "2019",
                "materials": {
                    "project": paths["project.json"],
                    "artifact": paths["artifact.arlb"],
                    "report": paths["report.json"],
                    "policy": paths["policy.json"],
                    "snapshot": paths["snapshot.json"],
                },
            })

            # 1. Positive control: ample steps succeeds
            ok = supervisor.run_supervised(
                g2_cli._worker, req,
                supervisor.HostLimits(10000, 256 * 1024 * 1024, 10_000_000),
                validate=g2_cli._validate_replay,
            )
            self.assertIsNone(ok.diagnostic, ok.diagnostic)
            self.assertEqual(json.loads(ok.payload)["status"], "replayed_equivalent")

            # 2. Business rejection control: unauthorized permit still returns rejected
            bad_req = data.canonical({
                **json.loads(req),
                "permit": paths["bad_permit.json"],
            })
            rej = supervisor.run_supervised(
                g2_cli._worker, bad_req,
                supervisor.HostLimits(10000, 256 * 1024 * 1024, 10_000_000),
                validate=g2_cli._validate_replay,
            )
            self.assertIsNone(rej.diagnostic, rej.diagnostic)
            self.assertEqual(json.loads(rej.payload), {
                "status": "rejected",
                "replayed": False,
                "reason": "invalid_or_unauthorized_material",
            })

            # 3. Exact I_HOST during report file read with >100 remaining steps
            # Previously swallowed into 76-byte rejected payload with diagnostic=None.
            steps_cap = len(req) + len(idx_bytes) + len(perm_bytes) + min(250, len(rep_bytes) - 1)
            stopped = supervisor.run_supervised(
                g2_cli._worker, req,
                supervisor.HostLimits(10000, 256 * 1024 * 1024, steps_cap),
                validate=g2_cli._validate_replay,
            )
            self.assertIsNone(stopped.payload)
            self.assertIsNotNone(stopped.diagnostic)
            self.assertEqual(stopped.diagnostic["code"], "I_HOST")

            # 4. Direct worker I_TIME check: expired guard must propagate I_TIME, not rejected
            expired_guard = supervisor.Guard(10_000_000, 1)
            with self.assertRaises(ArlError) as cm:
                g2_cli._worker(req, expired_guard)
            self.assertEqual(cm.exception.code, "I_TIME")

    # --- P1-1(b)/(c): report.validate_report M4 evidence & E_CONFLICT invariants ---

    def test_p1_1b_evidence_state_consistency(self):
        base = _obj("report.expected.json")

        # Negative 1: partial row disguised as unavailable + completed
        r = deepcopy(base)
        r["evidence"][0]["reason"] = "unavailable"
        r["evidence"][0]["rows"][0].update(state="partial", seen=0, total=2)
        with self.assertRaises(report.ReportRejected):
            report.validate_report(data.canonical(r))

        # Negative 2: conflict row disguised as unavailable or stale
        for bad_reason in ("unavailable", "stale"):
            r = deepcopy(base)
            r["evidence"][0]["reason"] = bad_reason
            r["evidence"][0]["rows"][0].update(state="conflict", seen=0, total=None)
            with self.subTest(bad_reason=bad_reason), self.assertRaises(report.ReportRejected):
                report.validate_report(data.canonical(r))

        # Negative 3: single observed row disguised as unavailable or conflict
        for bad_reason in ("unavailable", "conflict"):
            r = deepcopy(base)
            r["evidence"][0]["reason"] = bad_reason
            with self.subTest(single_obs_reason=bad_reason), self.assertRaises(report.ReportRejected):
                report.validate_report(data.canonical(r))

        # Negative 4: explicit stale row disguised as unavailable
        r = deepcopy(base)
        r["evidence"][0]["reason"] = "unavailable"
        r["evidence"][0]["rows"][0].update(state="stale", seen=0, total=None)
        with self.assertRaises(report.ReportRejected):
            report.validate_report(data.canonical(r))

        # Negative 5: non-observed unknown row disguised as stale
        r = deepcopy(base)
        r["evidence"][0]["reason"] = "stale"
        r["evidence"][0]["rows"][0].update(state="unknown", seen=0, total=None)
        with self.assertRaises(report.ReportRejected):
            report.validate_report(data.canonical(r))

        # Positive controls: valid conflict (2 observed rows), valid stale + 2 observed -> conflict,
        # valid unavailable (unknown row)
        r_conf = deepcopy(base)
        r_conf["evidence"][0]["reason"] = "conflict"
        row2 = deepcopy(r_conf["evidence"][0]["rows"][0])
        row2["ref"] = "E0002"
        r_conf["evidence"][0]["rows"].append(row2)
        r_conf["rules"][0]["tests"][0]["truth"] = "U"
        r_conf["rules"][0]["verdict"] = "unknown"
        r_conf["overall"] = "unknown"
        report.validate_report(data.canonical(r_conf))

        r_stale_conf = deepcopy(r_conf)
        row3 = deepcopy(row2)
        row3.update(ref="E0003", state="stale", seen=0, total=None)
        r_stale_conf["evidence"][0]["rows"].append(row3)
        report.validate_report(data.canonical(r_stale_conf))

        r_unavail = deepcopy(base)
        r_unavail["evidence"][0]["reason"] = "unavailable"
        r_unavail["evidence"][0]["rows"][0].update(state="unknown", seen=0, total=None)
        r_unavail["rules"][0]["tests"][0]["truth"] = "U"
        r_unavail["rules"][0]["verdict"] = "unknown"
        r_unavail["overall"] = "unknown"
        report.validate_report(data.canonical(r_unavail))

    def test_p1_1c_e_conflict_branch_validation(self):
        # Negative 1 & 2: 0 hits or 1 hit on single-branch minimal artifact
        b = host.authorize(verifier.verify(ART), _raw("policy.test.json")).bind_snapshot(_raw("snapshot.json"))
        r = report.run_bound(b)
        for tests in ([], [{"label": "yes", "truth": "T"}]):
            forged = deepcopy(r)
            forged["status"] = "error"
            forged["overall"] = "unknown"
            forged["scope"] = "none"
            forged["reason"] = "E_CONFLICT"
            forged["diagnostic"] = {
                "phase": "execute", "code": "E_CONFLICT", "path": "rules/0",
                "byte": None, "function": None, "pc": None,
            }
            forged["rules"][0].update(status="error", verdict="unknown", reason="E_CONFLICT", tests=tests)
            with self.subTest(hits=len(tests)):
                with self.assertRaises(report.ReportRejected):
                    report.validate_report(data.canonical(forged))
                with self.assertRaises(report.ReportRejected):
                    report.validate_report(data.canonical(forged), bound=b)

        # Positive & incomplete-branches negative on a 3-branch conflict rule
        p = _obj("project.json")
        src = (
            b'arl 0.6;\n'
            b'rule check {\n'
            b'  when a: env.flag result normal reason "a";\n'
            b'  when b: env.flag result abnormal reason "b";\n'
            b'  when c: false result normal reason "c";\n'
            b'  otherwise result abnormal reason "no";\n'
            b'  uncertain result unknown reason "u";\n'
            b'  evidence [env.flag];\n'
            b'}\n'
        )
        p["modules"][0]["digest"] = data.digest(src)
        s = _obj("snapshot.json")
        s["project"] = data.digest(data.canonical(p))
        art3 = compiler.compile_source(p, {"lab.main": src})
        v3 = verifier.verify(art3)
        b3 = host.authorize(v3, _raw("policy.test.json")).bind_snapshot(s)
        actual = report.run_bound(b3)
        self.assertEqual(actual["diagnostic"]["code"], "E_CONFLICT")
        report.validate_report(data.canonical(actual))
        report.validate_report(data.canonical(actual), bound=b3)

        # Drop third branch 'c' while claiming E_CONFLICT: must fail with verified/bound
        truncated = deepcopy(actual)
        truncated["rules"][0]["tests"] = truncated["rules"][0]["tests"][:2]
        with self.assertRaises(report.ReportRejected):
            report.validate_report(data.canonical(truncated), bound=b3)

    # --- P1-2: Meter.start() atomic _started rollback ---

    def test_p1_2_meter_start_failure_does_not_leak_deadline(self):
        now = [1_000_000_000]
        clock = lambda: now[0]

        # Direct Meter checks: I_WORK, I_MEMORY, and invalid args
        for lim, expect in (
            ({"work": "1", "memory": "100000", "wall_ms": "10"}, "I_WORK"),
            ({"work": "100000", "memory": "1", "wall_ms": "10"}, "I_MEMORY"),
        ):
            m = meter.Meter(lim, lim, clock=clock)
            with self.assertRaises(ArlError) as cm:
                m.start(100, 100, 1, 1, 1)
            self.assertEqual(cm.exception.code, expect)
            self.assertIsNone(m.project_started_ns)
            self.assertIsNone(m.deadline_ns)
            self.assertEqual((m.spent, m.allocated), (0, 0))

        m_bad = meter.Meter(
            {"work": "100000", "memory": "100000", "wall_ms": "10"},
            {"work": "100000", "memory": "100000", "wall_ms": "10"},
            clock=clock,
        )
        with self.assertRaises(ArlError) as cm:
            m_bad.start(-1, 0, 0, 0, 0)
        self.assertEqual(cm.exception.code, "E_INTERNAL")
        self.assertIsNone(m_bad.project_started_ns)

        # End-to-end VM + report.build with advancing synthetic clock
        pol = _obj("policy.test.json")
        pol["limits"] = {"work": "1", "memory": "100000", "wall_ms": "10"}
        b = host.authorize(verifier.verify(ART), pol).bind_snapshot(_raw("snapshot.json"))
        outcome, finish = vm.run_managed(b, clock=clock)
        self.assertEqual(outcome["diagnostic"]["code"], "I_WORK")
        self.assertIsNone(finish.project_started_ns)
        self.assertIsNone(finish.logical_deadline_ns)
        # Advance clock past wall_ms (10ms) before report.build: must keep I_WORK, not I_TIME
        now[0] += 50_000_000
        built = report.build(b, outcome, commit=finish)
        self.assertEqual(built["diagnostic"]["code"], "I_WORK")
        self.assertEqual(built["diagnostic"]["phase"], "execute")
        self.assertIsNotNone(built["identity"])

        # Positive control: when start succeeds, advancing past wall_ms must trigger report/I_TIME
        pol_ok = _obj("policy.test.json")
        pol_ok["limits"]["wall_ms"] = "10"
        b_ok = host.authorize(verifier.verify(ART), pol_ok).bind_snapshot(_raw("snapshot.json"))
        out_ok, fin_ok = vm.run_managed(b_ok, clock=clock)
        self.assertIsNotNone(fin_ok.project_started_ns)
        self.assertIsNotNone(fin_ok.logical_deadline_ns)
        now[0] += 50_000_000
        late = report.build(b_ok, out_ok, commit=fin_ok)
        self.assertEqual((late["diagnostic"]["phase"], late["diagnostic"]["code"]), ("report", "I_TIME"))
        self.assertIsNone(late["identity"])

    # --- P1-3: _BC.verify backend crash must raise P_AUTH, not return False ---

    def test_p1_3_bc_verify_error_classification(self):
        bc = crypto._BC.__new__(crypto._BC)
        raw_pk = b"\x11" * crypto.SIGNING_KEY_SIZE
        sig = b"\x22" * crypto.SIGNATURE_SIZE
        msg = b"synthetic-msg"
        ctx = b"ARL.release.1"

        with patch.object(bc, "run", return_value=(0, [b"\1"])):
            self.assertTrue(bc.verify(raw_pk, sig, msg, ctx))
        with patch.object(bc, "run", return_value=(0, [b"\0"])):
            self.assertFalse(bc.verify(raw_pk, sig, msg, ctx))
        for bad_return in ((4, None), (1, None), (0, [b"\2"]), (0, [])):
            with self.subTest(bad_return=bad_return), \
                 patch.object(bc, "run", return_value=bad_return):
                with self.assertRaises(ArlError) as cm:
                    bc.verify(raw_pk, sig, msg, ctx)
                self.assertEqual((cm.exception.code, cm.exception.phase, cm.exception.path),
                                 ("P_AUTH", "package", "package"))

    # --- P1-4 & P2-9a: g3/cli.py Linux single-receipt & Windows dual-peak receipt ---

    def _sample_committed_envelope_bytes(self):
        b = host.authorize(verifier.verify(ART), _raw("policy.test.json")).bind_snapshot(_raw("snapshot.json"))
        rep = report.run_bound(b)
        manifest = _obj("manifest.unsigned.json")
        m_id = data.digest(data.canonical(manifest))
        t_id = data.digest(b"synthetic-transport")
        trust_digest = data.digest(b"synthetic-trust")
        env = {
            "schema": "arl.g3.lab-envelope/1",
            "mode": "test-lab",
            "route": "current",
            "production_approved": False,
            "formal_success": False,
            "lab_committed": True,
            "trust": {
                "adopted": {"epoch": "1", "digest": trust_digest, "updated_ms": "1010"},
                "current": "trusted",
                "checked_ms": "1010",
                "checked": {"epoch": "1", "digest": trust_digest, "updated_ms": "1010"},
            },
            "adopted_decision_ms": "1010",
            "release_identity": {
                "manifest": m_id,
                "transport": t_id,
                "publisher": "lab",
                "release": "demo",
                "version": "1",
                "artifact": rep["identity"]["artifact"],
                "project": rep["identity"]["project"],
                "snapshot": rep["identity"]["snapshot"],
                "protection": "plain",
                "recipient": None,
            },
            "test_report": rep,
        }
        return loader.envelope_bytes(env)

    def test_p1_4_g3_cli_linux_single_receipt_ordering(self):
        payload = self._sample_committed_envelope_bytes()
        now = time.monotonic_ns()
        got = supervisor.Supervised(payload, None, 12, 4096, now, now + 10**9, None, 100000)

        for fail_on_final_check in (True, False):
            with self.subTest(fail_on_final_check=fail_on_final_check):
                checks = [0]

                class _FakePubGuard:
                    def __init__(self, _got, _limits):
                        pass

                    @contextmanager
                    def enforce(self):
                        yield

                    def output(self, _raw):
                        pass

                    def step(self, _n):
                        pass

                    def wall_ms(self):
                        return 15

                    def peak_bytes(self):
                        return 8192

                    def check(self):
                        checks[0] += 1
                        # 1st check: before _emit; 2nd check: after _emit; 3rd check: after sampling wall/peak
                        if fail_on_final_check and checks[0] == 3:
                            raise ArlError("I_TIME", "report", "report")

                stdout_buf = io.BytesIO()
                stderr_buf = io.BytesIO()
                fake_stdout = type("S", (), {"buffer": stdout_buf})()
                fake_stderr = type("S", (), {"buffer": stderr_buf})()
                with patch.object(g3_cli.sys, "platform", "linux"), \
                     patch.object(g3_cli.sys, "stdout", fake_stdout), \
                     patch.object(g3_cli.sys, "stderr", fake_stderr), \
                     patch.object(supervisor, "run_supervised", return_value=got), \
                     patch.object(supervisor, "PublicationGuard", _FakePubGuard):
                    rc = g3_cli.main(["run-public-bundle", "--test-lab", "--bundle", "unused.json"])

                lines = [json.loads(line) for line in stderr_buf.getvalue().splitlines() if line]
                self.assertEqual(len(lines), 1, lines)
                if fail_on_final_check:
                    self.assertEqual(rc, 2)
                    self.assertEqual(lines[0]["status"], "commit_in_doubt")
                    self.assertFalse(lines[0]["success_receipt"])
                else:
                    self.assertEqual(rc, 0)
                    self.assertEqual(lines[0]["status"], "lab_transport_confirmed")
                    self.assertTrue(lines[0]["success_receipt"])
                    self.assertEqual(lines[0]["wall_ms"], "15")
                    self.assertEqual(lines[0]["peak_bytes"], "8192")

    def test_p2_9a_g3_cli_windows_receipt_includes_dual_peak_metrics(self):
        payload = self._sample_committed_envelope_bytes()
        now = time.monotonic_ns()
        got = supervisor.Supervised(
            payload, None, 10, 4096, now, now + 10**10, None, 100000, peak_commit_bytes=16384
        )
        published = supervisor.Supervised(
            b"", None, 14, 8192, now, now + 10**10, None, 90000,
            publication_flags=supervisor.STDOUT_ATTEMPTED | supervisor.STDOUT_FLUSHED,
            peak_commit_bytes=32768,
        )
        stderr_buf = io.BytesIO()
        fake_stderr = type("S", (), {"buffer": stderr_buf})()
        with patch.object(g3_cli.sys, "platform", "win32"), \
             patch.object(g3_cli.sys, "stderr", fake_stderr), \
             patch.object(supervisor, "run_supervised", return_value=got), \
             patch.object(supervisor, "publish_windows_stdout", return_value=published):
            rc = g3_cli.main(["run-public-bundle", "--test-lab", "--bundle", "unused.json"])

        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in stderr_buf.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 1)
        rcpt = lines[0]
        self.assertEqual(rcpt["status"], "lab_transport_confirmed")
        self.assertEqual(rcpt["peak_bytes"], "8192")
        self.assertEqual(rcpt["peak_working_set_bytes"], "8192")
        self.assertEqual(rcpt["peak_job_commit_bytes"], "32768")

    # --- P2-2: data.authorize_test accepts canonical policy bytes ---

    def test_p2_2_authorize_test_accepts_canonical_bytes(self):
        proj = _obj("project.json")
        pol_raw = _raw("policy.test.json")
        pol_dict = json.loads(pol_raw)
        from_bytes = data.authorize_test(proj, pol_raw)
        from_dict = data.authorize_test(proj, pol_dict)
        self.assertEqual(data.canonical(from_bytes), data.canonical(from_dict))

        for bad in (b"", pol_raw + b" ", b"[]", b"{not-json", b'{"mode":"test","mode":"test"}'):
            with self.subTest(bad=bad):
                with self.assertRaises(ArlError) as cm:
                    data.authorize_test(proj, bad)
                self.assertEqual((cm.exception.code, cm.exception.phase, cm.exception.path),
                                 ("P_DENIED", "authorize", "project"))

    # --- P2-4: g2/cli.py rejects --artifact "" as cli_error (rc=3) ---

    def test_p2_4_g2_cli_empty_artifact_is_cli_error(self):
        for argv in (
            [
                "run", "--artifact", "",
                "--project", str(R3 / "project.json"),
                "--source", "lab.main=" + str(R3 / "minimal.arl"),
                "--policy", str(R3 / "policy.test.json"),
                "--snapshot", str(R3 / "snapshot.json"),
            ],
            [
                "run", "--artifact", "",
                "--policy", str(R3 / "policy.test.json"),
                "--snapshot", str(R3 / "snapshot.json"),
            ],
        ):
            with self.subTest(argv=argv[:4]):
                out = []
                with patch.object(g2_cli, "_emit", out.append):
                    rc = g2_cli.main(argv)
                self.assertEqual(rc, 3)
                self.assertEqual(len(out), 1)
                self.assertEqual(json.loads(out[0]), {
                    "status": "cli_error",
                    "reason": "invalid_local_input_or_output",
                })

    # --- P2-5: TrustStore.current_status returns "unknown" when now_ms < issued_ms ---

    def test_p2_5_trust_store_current_status_future_issued_is_unknown(self):
        root_key = _SyntheticKey(b"p2-5-root")
        signer_key = _SyntheticKey(b"p2-5-signer")
        cfg = trust.TrustConfig(
            root_public=root_key.public_key,
            publishers=frozenset({"lab"}),
            max_offline_age_ms=1200,
            max_key_lifetime_ms=5000,
            test_lab=True,
        )
        body = _obj("trust.empty.json")
        body["root"] = data.digest(root_key.public_key)
        body["keys"] = [{
            "kid": data.digest(signer_key.public_key),
            "subject": "lab",
            "use": "sign",
            "public": signer_key.public_key.hex(),
            "from_ms": "800",
            "until_ms": "3000",
        }]
        manifest = _obj("manifest.unsigned.json")
        manifest["signer"] = data.digest(signer_key.public_key)
        manifest["issued_ms"] = "1200"
        manifest["expires_ms"] = "1500"

        with patch.object(crypto, "sign", side_effect=_stub_sign), \
             patch.object(crypto, "verify", side_effect=_stub_verify), \
             tempfile.TemporaryDirectory(prefix="arl6-p25-") as tmp:
            tr = trust.create_art1(body, root_key, test_lab=True)
            store = trust_store.TrustStore.create(Path(tmp) / "trust.json", cfg, trust_store.LabWitness())
            store.accept(tr, now_ms=1010)
            self.assertEqual(store.current_status(manifest, 1100), "unknown")
            self.assertEqual(store.current_status(manifest, 1200), "trusted")
            self.assertEqual(store.current_status(manifest, 1500), "expired")

    # --- P2-8a: verify_tables.position works without assert ---

    def test_p2_8a_verify_tables_position_explicit_checks(self):
        good = data.canonical({"a": {"b": [1, 2]}, "c": "x"})
        self.assertEqual(verify_tables.position(good, ("a", "b", "1")), good.index(b"2"))
        # Malformed delimiter bytes should return None cleanly via ValueError (not AssertionError)
        self.assertIsNone(verify_tables.position(b'{"a"1}', ("a",)))
        self.assertIsNone(verify_tables.position(b'{"a":1;"b":2}', ("b",)))


if __name__ == "__main__":
    unittest.main()
