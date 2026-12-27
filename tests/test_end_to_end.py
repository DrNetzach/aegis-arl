import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BASE=Path(__file__).resolve().parents[1]
FIX=BASE/"fixtures"/"r3"

def call(*args):
    proc=subprocess.run([sys.executable,"-B","-m","arl6",*map(str,args)],cwd=BASE,
                        capture_output=True,timeout=20,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
    return proc.returncode,proc.stdout,proc.stderr

def args(verb,suffix=None):
    result=[verb,"--project",FIX/"project.json","--source","lab.main="+str(FIX/"minimal.arl")]
    if verb=="run": result+=["--policy",FIX/"policy.test.json","--snapshot",suffix or FIX/"snapshot.json"]
    return result

class EndToEnd(unittest.TestCase):
    def test_version(self):
        code,out,err=call("version")
        self.assertEqual(code,0); self.assertEqual(err,b"")
        self.assertEqual(json.loads(out)["semantics"],"arl/0.6-r3")
        self.assertFalse(json.loads(out)["release"])
    def test_minimal(self):
        for verb in ["project","check","run"]:
            code,out,err=call(*args(verb))
            self.assertEqual((code,err),(0,b""),(verb,out,err))
            obj=json.loads(out);self.assertEqual(obj["status"],"completed" if verb=="run" else "ok")
            if verb=="run":
                self.assertEqual((obj["overall"],obj["scope"] ),("normal","full"))
                self.assertEqual(obj["rules"][0]["reads"],["flag"])
                self.assertEqual(obj["evidence"][0]["reason"],"known")
                self.assertEqual(obj["as_of_ms"],"1010")
                self.assertNotIn("value",obj["evidence"][0]["rows"][0])
                self.assertNotIn("resources",obj)
                self.assertEqual(call(*args("run"))[1],out)
    def test_old_project_is_not_current(self):
        code,out,err=call("check","--project",BASE/"fixtures"/"r1"/"vectors"/"project.json",
                          "--source","lab.main="+str(FIX/"minimal.arl"))
        # Materializer may preserve just the vectors/ contents in fixtures/r1.
        if code==3 and not (BASE/"fixtures"/"r1"/"vectors"/"project.json").exists():
            code,out,err=call("check","--project",BASE/"fixtures"/"r1"/"project.json",
                              "--source","lab.main="+str(FIX/"minimal.arl"))
        self.assertEqual(code,2,out);self.assertEqual(json.loads(out)["diagnostic"]["code"],"M_VERSION")
        code,out,err=call("check","--project",BASE/"fixtures"/"r2"/"project.json",
                          "--source","lab.main="+str(FIX/"minimal.arl"))
        self.assertEqual(code,2,out)
        self.assertEqual(json.loads(out)["diagnostic"]["code"],"M_VERSION")
    def test_refuses_noncanonical_and_ungranted_before_eval(self):
        with tempfile.TemporaryDirectory(prefix="arl6-e2e-") as d:
            f=Path(d)/"test-input.json"
            f.write_bytes((FIX/"snapshot.json").read_bytes()+b"\n")
            code,out,_=call(*args("run",f))
            self.assertEqual(code,2);self.assertEqual(json.loads(out)["diagnostic"]["phase"],"snapshot")
            pol=json.loads((FIX/"policy.test.json").read_bytes());pol["grants"]=[]
            f.write_bytes(json.dumps(pol,sort_keys=True,separators=(",",":")).encode())
            argv=args("run"); argv[argv.index("--policy")+1]=f
            argv[argv.index("--snapshot")+1]=Path(d)/"MUST_NOT_BE_OPENED"
            code,out,_=call(*argv)
            self.assertEqual(code,2);self.assertEqual(json.loads(out)["diagnostic"]["code"],"P_DENIED")
            self.assertEqual(json.loads(out)["rules"],[])
    def test_source_tamper_and_duplicate_mapping(self):
        with tempfile.TemporaryDirectory(prefix="arl6-e2e-") as d:
            f=Path(d)/"copy.arl";f.write_bytes((FIX/"minimal.arl").read_bytes()+b"\n")
            a=args("check");a[-1]="lab.main="+str(f)
            code,out,_=call(*a);self.assertEqual(code,2)
            self.assertEqual(json.loads(out)["diagnostic"]["code"],"M_LOCK")
        code,out,_=call(*args("check"),"--source","lab.main=never-read")
        self.assertEqual(code,3);self.assertEqual(json.loads(out)["code"],"LOCAL_INPUT")
    def test_missing_policy_or_implicit_legacy_refused(self):
        code,_,_=call(*args("run")[:-4]);self.assertNotEqual(code,0)
        code,_,_=call("legacy","--frame",FIX/"project.json");self.assertNotEqual(code,0)
