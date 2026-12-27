"""Publication barrier: real CLI reproduction plus bounded controlled failures."""
import json,os,sys,time,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

from arl6 import data
from arl6.g2 import cli,report,supervisor

BASE=Path(__file__).resolve().parents[1]
R=BASE/"fixtures/r3"
ART=bytes.fromhex((R/"minimal.arlb.hex").read_text())

def deadline_worker(request,guard):
    guard.bind_project_deadline(time.monotonic_ns()+150_000_000)
    time.sleep(.6)
    return b"too late"

def receipt(raw,hard_ms=1000,project_ms=None,output=8*1024*1024):
    # Controlled, private finalization test: the real CLI separately supplies
    # the actual supervised receipt. No source/data acquired here.
    now=time.monotonic_ns()
    limits=supervisor.HostLimits(hard_ms,512*1024*1024,5_000_000,max_output_bytes=output)
    got=supervisor.Supervised(raw,None,0,16*1024*1024,now,now+hard_ms*1_000_000,
        None if project_ms is None else now+project_ms*1_000_000,5_000_000)
    return got,limits

class PublishFailures(unittest.TestCase):
    def do(self,cmd,got,limits,path,**kw):
        stdout,receipts=[],[]
        with patch.object(cli,"_emit",stdout.append),patch.object(cli,"_receipt",receipts.append):
            rc=cli._finalize(cmd,got,limits,str(path) if path is not None else None,**kw)
        return rc,stdout,receipts

    def check_stop(self,result,code,state="not_committed"):
        rc,out,rec=result
        self.assertEqual(rc,2)
        self.assertEqual(len(out),1)
        r=report.validate_report(out[0])
        self.assertEqual((r["diagnostic"]["code"],r["identity"],r["rules"]),(code,None,[]))
        self.assertEqual(r["overall"],"unknown")
        self.assertIsNone(r["resources"]["work"])
        self.assertEqual(rec[0]["status"],state)
        self.assertFalse(rec[0]["success_receipt"])

    def test_project_deadline_shared_with_parent(self):
        got=supervisor.run_supervised(deadline_worker,b"x",supervisor.HostLimits(3000,256*1024*1024,1000))
        self.assertEqual(got.diagnostic["code"],"I_TIME")
        self.assertIsNone(got.payload)
        self.assertIsNotNone(got.project_deadline_ns)
        self.assertLess(got.project_deadline_ns,got.hard_deadline_ns)
        self.assertLess(got.wall_ms,3000)

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_real_original_audit_fsync_slow_no_success(self):
        # The original 6.3 probe: real worker, project 400 ms, hard 2500 ms,
        # parent fsync held 2600 ms. If the project deadline already stops the
        # worker, the parent must not reach fsync at all.
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            p=Path(folder);a=p/"a.arlb";a.write_bytes(ART);q=p/"policy.json"
            pol=json.loads((R/"policy.test.json").read_bytes());pol["limits"]["wall_ms"]="400";q.write_bytes(data.canonical(pol))
            out=p/"result.json";stdout,receipts=[],[]
            orig=os.fsync;called=[]
            def slow(fd):
                called.append(True);time.sleep(2.6);return orig(fd)
            start=time.monotonic()
            with patch.object(cli,"_emit",stdout.append),patch.object(cli,"_receipt",receipts.append),patch.object(os,"fsync",slow):
                rc=cli.main(["run","--artifact",str(a),"--policy",str(q),"--snapshot",str(R/"snapshot.json"),
                             "--output",str(out),"--hard-wall-ms","2500"])
            self.check_stop((rc,stdout,receipts),"I_TIME")
            self.assertFalse(out.exists());self.assertFalse(list(p.glob(".arl6-*")))
            # Allow scheduler / independently reserved failure serialization
            # overhead; no successful response even if the OS stops late.
            self.assertLess(time.monotonic()-start,5)
            self.assertTrue(not called or len(called)==1)

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_explicit_parent_slow_fsync_interrupt(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            dest=Path(folder)/"result.arlb";orig=os.fsync;called=[]
            def slow(fd):
                called.append(True);time.sleep(.65);return orig(fd)
            # Project earlier than hard: prove the parent's actual fsync was
            # entered, interrupted at the project deadline, and never linked.
            g,l=receipt(ART,hard_ms=2000,project_ms=200)
            with patch.object(os,"fsync",slow):
                res=self.do("compile",g,l,dest)
            self.check_stop(res,"I_TIME");self.assertEqual(called,[True])
            self.assertFalse(dest.exists());self.assertFalse(list(dest.parent.glob(".arl6-*")))

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_final_second_fsync_still_under_same_deadline(self):
        r=cli.evaluate_artifact(ART,(R/"policy.test.json").read_bytes(),(R/"snapshot.json").read_bytes())
        raw=report.bytes_report(r)
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            out=Path(folder)/"report.json";calls=[];orig=os.fsync
            def delayed_second(fd):
                calls.append(True)
                if len(calls)==2:time.sleep(.65)
                return orig(fd)
            g,l=receipt(raw,hard_ms=2000,project_ms=250)
            with patch.object(os,"fsync",delayed_second):
                result=self.do("run",g,l,out)
            self.check_stop(result,"I_TIME")
            self.assertEqual(len(calls),2);self.assertFalse(out.exists())
            self.assertFalse(list(out.parent.glob(".arl6-*")))

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_late_atomic_link_is_in_doubt_never_deleted(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            dest=Path(folder)/"result.arlb";orig=os.link;calls=[]
            def committed_then_late(src,dst):
                orig(src,dst);calls.append(True);time.sleep(.65)
            g,l=receipt(ART,hard_ms=2000,project_ms=200)
            with patch.object(os,"link",committed_then_late):
                result=self.do("compile",g,l,dest)
            self.check_stop(result,"I_TIME","commit_in_doubt")
            self.assertEqual(calls,[True])
            self.assertEqual(dest.read_bytes(),ART) # no silent rollback of visibility
            self.assertTrue(result[2][0]["target_may_exist"])
            self.assertFalse(list(dest.parent.glob(".arl6-*")))

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_cancel_after_stage_before_link(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            dest=Path(folder)/"result.arlb";orig=os.fsync;stop=[False]
            def slow(fd):
                orig(fd);stop[0]=True
            g,l=receipt(ART,hard_ms=1500)
            with patch.object(os,"fsync",slow):
                result=self.do("compile",g,l,dest,cancel=lambda:stop[0])
            self.check_stop(result,"I_HOST")
            self.assertTrue(stop[0]);self.assertFalse(dest.exists())

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_output_upper_limit_existing_target_and_normal_receipt(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            d=Path(folder);out=d/"result.arlb"
            g,l=receipt(ART,output=len(ART)-1)
            self.check_stop(self.do("compile",g,l,out),"I_OUTPUT")
            self.assertFalse(out.exists())
            out.write_bytes(b"prior")
            g,l=receipt(ART,hard_ms=1500)
            rc,stdout,rec=self.do("compile",g,l,out)
            self.assertEqual(rc,3);self.assertEqual(out.read_bytes(),b"prior")
            self.assertFalse(any(x.get("status")=="commit_confirmed" for x in rec))
            fresh=d/"fresh.arlb";g,l=receipt(ART,hard_ms=1500)
            rc,stdout,rec=self.do("compile",g,l,fresh)
            self.assertEqual(rc,0);self.assertEqual(fresh.read_bytes(),ART)
            self.assertEqual(json.loads(stdout[0])["artifact"],data.digest(ART))
            self.assertEqual(rec[0]["status"],"commit_confirmed")
            self.assertGreaterEqual(int(rec[0]["wall_ms"]),int(rec[0]["report_seal_sample_ms"]))

    @unittest.skipUnless(sys.platform=="linux","Linux-only SIGALRM/RLIMIT_AS parent publication barrier; Windows uses test_g3_windows_supervisor.py")
    def test_actual_final_report_bytes_validated_after_physical_rewrite(self):
        # A real sealed VM run, then a fault injected ONLY at the second (final
        # rewritten-byte) validation. The destination may never be visible.
        r=cli.evaluate_artifact(ART,(R/"policy.test.json").read_bytes(),(R/"snapshot.json").read_bytes())
        raw=report.bytes_report(r);orig=cli._validate_run;seen=[]
        with tempfile.TemporaryDirectory(prefix="arl6-g2-pub-") as folder:
            out=Path(folder)/"report.json"
            def reject_final(payload):
                seen.append(payload)
                if len(seen)==2:raise cli.ArlError("E_INTERNAL","report","report")
                return orig(payload)
            g,l=receipt(raw,hard_ms=3000)
            with patch.object(cli,"_validate_run",reject_final):
                result=self.do("run",g,l,out)
            self.check_stop(result,"E_INTERNAL")
            self.assertEqual(len(seen),2);self.assertNotEqual(seen[0],seen[1])
            self.assertFalse(out.exists());self.assertFalse(list(out.parent.glob(".arl6-*")))

if __name__=="__main__":unittest.main()

