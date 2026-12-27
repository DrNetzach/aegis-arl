"""Real CLI integration through Linux hard-limit supervisor. No real data."""
from pathlib import Path
import tempfile,sys,subprocess,json,unittest
from arl6 import data
from arl6.g2 import report,replay
BASE=Path(__file__).resolve().parents[1]
R=BASE/"fixtures"/"r3"
def cli(*args):
    p=subprocess.run([sys.executable,"-B","-m","arl6.g2",*map(str,args)],cwd=BASE,capture_output=True,timeout=35)
    return p.returncode,p.stdout,p.stderr
def source_args():return ["--project",R/"project.json","--source","lab.main="+str(R/"minimal.arl")]

class CLI_EndToEnd(unittest.TestCase):
    def test_full_compile_verify_run_replay(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-e2e-") as tmp:
            d=Path(tmp);art=d/"a.arlb";out=d/"r.json"
            rc,buf,err=cli("compile",*source_args(),"--output",art)
            self.assertEqual(rc,0,(buf,err));self.assertEqual(art.read_bytes(),bytes.fromhex((R/"minimal.arlb.hex").read_text()))
            rc,buf,err=cli("verify","--artifact",art)
            self.assertEqual(rc,0,(buf,err));self.assertEqual(json.loads(buf)["status"],"verified")
            rc,buf,err=cli("run","--artifact",art,"--snapshot",R/"snapshot.json","--policy",R/"policy.test.json","--output",out)
            self.assertEqual(rc,0,(buf,err));self.assertEqual(buf,out.read_bytes())
            r=report.validate_report(buf);self.assertEqual(r["status"],"completed")
            self.assertEqual((r["resources"]["work"],r["resources"]["memory"]),("57","7511"))
            self.assertGreater(int(r["resources"]["wall_ms"]),0);self.assertGreater(int(r["resources"]["peak_bytes"]),0)
            idx=replay.create_index(buf,(R/"project.json").read_bytes(),art.read_bytes(),(R/"snapshot.json").read_bytes(),(R/"policy.test.json").read_bytes())
            ip=d/"index.json";ip.write_bytes(data.canonical(idx));p=d/"permit.json"
            p.write_bytes(data.canonical({"mode":"test","recipient":"local-review","purpose":"offline-replay",
                "index":data.digest(ip.read_bytes()),"expires_ms":"2020","allow_snapshot":True}))
            rc,buf,err=cli("replay","--index",ip,"--permit",p,"--decision-ms","2019","--project",R/"project.json",
                           "--report",out,"--artifact",art,"--policy",R/"policy.test.json","--snapshot",R/"snapshot.json")
            self.assertEqual(rc,0,(buf,err));q=json.loads(buf)
            self.assertTrue(q["replayed"]);self.assertEqual(q["status"],"replayed_equivalent")
            self.assertEqual(q["new_report"]["as_of_ms"],"1010")
            self.assertEqual(q["new_report_id"],report.report_id(q["new_report"]))
            self.assertEqual(q["original_report"],data.digest(out.read_bytes()))
            # A second compile cannot overwrite the first artifact.
            old=art.read_bytes();rc,buf,err=cli("compile",*source_args(),"--output",art)
            self.assertEqual(rc,3);self.assertEqual(art.read_bytes(),old)
    def test_real_cli_denied_before_missing_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-e2e-") as tmp:
            d=Path(tmp);p=d/"deny.json"
            policy=json.loads((R/"policy.test.json").read_bytes());policy["grants"]=[];p.write_bytes(data.canonical(policy))
            rc,buf,err=cli("run",*source_args(),"--policy",p,"--snapshot",d/"must_not_exist")
            self.assertEqual(rc,2,(buf,err));r=report.validate_report(buf)
            self.assertEqual((r["diagnostic"]["phase"],r["diagnostic"]["code"]),("authorize","P_DENIED"))
            self.assertIsNone(r["identity"]);self.assertEqual(r["rules"],[])
    def test_physical_supervision_failure_and_recovery(self):
        a=["run",*source_args(),"--snapshot",R/"snapshot.json","--policy",R/"policy.test.json"]
        rc,buf,err=cli(*a,"--hard-wall-ms","1");self.assertEqual(rc,2,(buf,err))
        r=report.validate_report(buf);self.assertEqual(r["diagnostic"]["code"],"I_TIME")
        self.assertIsNone(r["identity"]);self.assertEqual(r["rules"],[])
        rc,buf,err=cli(*a);self.assertEqual(rc,0,(buf,err));self.assertEqual(json.loads(buf)["overall"],"normal")
    def test_compile_guard_budget_stop_no_output(self):
        with tempfile.TemporaryDirectory(prefix="arl6-g2-e2e-") as tmp:
            out=Path(tmp)/"must-not-publish.arlb"
            rc,buf,err=cli("compile",*source_args(),"--output",out,"--hard-steps","1500")
            self.assertEqual(rc,2,(buf,err));self.assertFalse(out.exists())
            r=report.validate_report(buf);self.assertEqual(r["diagnostic"]["code"],"I_HOST")
