"""Win64 Job Object actual tests, run by the local Windows Actions runner."""
import json,os,sys,time,tempfile,subprocess,unittest
from pathlib import Path
from dataclasses import dataclass,replace
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
from arl6 import data
from arl6.g2 import supervisor,cli,report
from arl6.errors import ArlError
R=BASE/"fixtures/r3"
ART=bytes.fromhex((R/"minimal.arlb.hex").read_text())
WIN=sys.platform=="win32" and sys.maxsize>2**32
CAP=128*1024*1024

def own_worker(raw,guard):
    from arl6.g2.windows_job import current_in_job,metrics
    if guard.host_check():raise ArlError("I_TIME","report","report")
    if not current_in_job():raise ArlError("I_HOST","report","report")
    req=json.loads(raw)
    mode=req["mode"]
    if "marker" in req:Path(req["marker"]).write_text("started",encoding="ascii")
    if mode=="wait":time.sleep(2)
    if mode=="steps":guard.step(guard.remaining+1)
    if mode=="output":return b"x"*4097
    if mode=="memory":
        # Request commitment, NOT a touched large bytes array. The Job cap
        # already includes the interpreter, so asking for the entire cap must
        # fail. If the OS wrongly accepts it, immediately free the reservation.
        import ctypes as C
        from ctypes import wintypes as W
        k=C.WinDLL("kernel32",use_last_error=True)
        alloc=k.VirtualAlloc;alloc.restype=C.c_void_p
        alloc.argtypes=[C.c_void_p,C.c_size_t,W.DWORD,W.DWORD]
        free=k.VirtualFree;free.restype=W.BOOL;free.argtypes=[C.c_void_p,C.c_size_t,W.DWORD]
        ptr=alloc(None,int(req["cap"]),0x3000,0x04)
        if ptr:free(ptr,0,0x8000)
        return data.canonical({"native_allocation_denied":not bool(ptr)})
    if mode=="active":
        # A fixed minimal trusted child would write this test marker. Native
        # active-process limit prevents its task from executing.
        marker=req["child_marker"]
        try:
            subprocess.run([sys.executable,"-B","-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('escaped')",marker],
                           stdin=subprocess.DEVNULL,capture_output=True,timeout=2)
        except (OSError,subprocess.TimeoutExpired):pass
        return data.canonical({"child_started":Path(marker).exists()})
    if mode=="deadline":
        guard.bind_project_deadline(time.monotonic_ns()+250_000_000)
        time.sleep(.8)
    rss,commit=metrics()
    return data.canonical({"in_job":True,"working_set":str(rss),"commit":str(commit)})

def ready_then_wait(gate,started):
    if gate.wait(timeout=3):
        started.set();time.sleep(5)

def prepared_worker(raw,guard):
    guard.bind_project_deadline(time.monotonic_ns()+4000_000_000)
    if raw==b"report":
        return report.bytes_report(cli.evaluate_artifact(ART,(R/"policy.test.json").read_bytes(),
                                                         (R/"snapshot.json").read_bytes(),guard=guard))
    return ART

@dataclass(frozen=True)
class FaultPublisher:
    mode:str
    dest:str
    marker:str
    staging:str
    prior:object
    physical:object

    def __call__(self,raw,guard):
        ogfsync=os.fsync;oglink=os.link;calls=0
        def delayed():
            Path(self.marker).write_text("entered",encoding="ascii")
            # Bounded benign sleep only. Parent watchdog should terminate this
            # exact Job before this can return; no memory or machine pressure.
            time.sleep(max(0,(min(guard._deadline,guard._project_deadline or guard._deadline)-time.monotonic_ns())/1e9)+.2)
        def fsync(fd):
            nonlocal calls
            calls+=1
            if (self.mode=="slow-first" and calls==1) or (self.mode=="slow-second" and calls==2):delayed()
            return ogfsync(fd)
        def link(src,dst):
            oglink(src,dst)
            if self.mode=="late-link":delayed()
        from dataclasses import replace as rp
        sink=[]
        with patch.object(os,"fsync",fsync),patch.object(os,"link",link):
            rc=cli._finalize("run" if self.mode=="slow-second" else "compile",
                    rp(self.prior,payload=raw),self.physical,self.dest,
                    external_guard=guard,emit=guard.emit_stdout,receipt_sink=sink.append,staging_dir=self.staging)
        return data.canonical({"rc":rc,"receipts":sink})

def probe_main(mode,dest,marker):
    physical=supervisor.HostLimits(8000,256*1024*1024,10_000_000)
    got=supervisor.run_supervised(prepared_worker,b"report" if mode=="slow-second" else b"artifact",physical)
    if got.diagnostic is not None:
        print(json.dumps({"earlier_stop":got.diagnostic,"wall_ms":got.wall_ms}));return 2
    with tempfile.TemporaryDirectory(prefix=".arl6-pub-",dir=Path(dest).parent) as staging:
        result=supervisor.run_windows_publication(
            FaultPublisher(mode,dest,marker,staging,replace(got,payload=b""),physical),got,physical)
    print(json.dumps({"diagnostic":result.diagnostic,"flags":result.publication_flags,
                      "wall_ms":result.wall_ms,"peak_commit_bytes":result.peak_commit_bytes,
                      "marker":Path(marker).exists(),"target":Path(dest).exists()}))
    return 0 if result.diagnostic is not None else 3

@unittest.skipUnless(WIN,"Windows-only native Job evidence; run on Win64 CI")
class WindowsNative(unittest.TestCase):
    def call(self,mode="normal",*,others=None,wall=6000,steps=1000000,out=4096,cap=CAP,cancel=None):
        req={"mode":mode};req.update(others or {})
        return supervisor.run_supervised(own_worker,data.canonical(req),
                supervisor.HostLimits(wall,cap,steps,max_output_bytes=out),cancel=cancel)

    def test_real_job_caps_and_two_distinct_native_metrics(self):
        got=self.call()
        self.assertIsNone(got.diagnostic,(got.diagnostic,got.wall_ms))
        row=json.loads(got.payload);self.assertTrue(row["in_job"])
        self.assertGreater(got.peak_bytes,0)
        self.assertGreater(got.peak_commit_bytes,0)
        self.assertLessEqual(got.peak_commit_bytes,CAP)
        self.assertGreater(int(row["working_set"]),0)
        self.assertGreater(int(row["commit"]),0)
        from arl6.g2.windows_job import Job,FLAGS
        j=Job(CAP)
        try:
            q=j.info()
            self.assertEqual(q.BasicLimitInformation.LimitFlags&FLAGS,FLAGS)
            self.assertEqual(q.BasicLimitInformation.ActiveProcessLimit,1)
            self.assertEqual((q.ProcessMemoryLimit,q.JobMemoryLimit),(CAP,CAP))
        finally:j.close()

    def test_failed_assignment_never_releases_gate(self):
        from arl6.g2.windows_job import Job
        with tempfile.TemporaryDirectory() as td:
            marker=Path(td)/"must_not_start"
            with patch.object(Job,"assign",side_effect=OSError("synthetic assignment rejection")):
                got=self.call(others={"marker":str(marker)})
            self.assertEqual(got.diagnostic["code"],"I_HOST")
            self.assertIsNone(got.payload)
            self.assertFalse(marker.exists())
        self.assertIsNone(self.call().diagnostic)

    def test_native_commit_limit_denies_without_touching_large_pages(self):
        with tempfile.TemporaryDirectory() as td:
            marker=Path(td)/"started"
            got=self.call("memory",others={"marker":str(marker),"cap":CAP},cap=CAP)
            self.assertIsNone(got.diagnostic,(got.diagnostic,got.wall_ms))
            self.assertTrue(marker.exists())
            self.assertTrue(json.loads(got.payload)["native_allocation_denied"])
            self.assertLessEqual(got.peak_commit_bytes,CAP)
        self.assertIsNone(self.call().diagnostic)

    def test_active_process_limit_prevents_tiny_child_task(self):
        with tempfile.TemporaryDirectory() as td:
            marker=Path(td)/"child-marker"
            got=self.call("active",others={"child_marker":str(marker)})
            self.assertIsNone(got.diagnostic,(got.diagnostic,got.wall_ms))
            self.assertFalse(json.loads(got.payload)["child_started"])
            self.assertFalse(marker.exists())

    def test_real_kill_on_last_job_handle_close(self):
        from arl6.g2.windows_job import Job
        import multiprocessing as mp
        ctx=mp.get_context("spawn");gate=ctx.Event();started=ctx.Event()
        j=Job(CAP);proc=ctx.Process(target=ready_then_wait,args=(gate,started),daemon=True)
        try:
            proc.start();j.assign(int(proc.sentinel));gate.set()
            self.assertTrue(started.wait(3))
            j.close();proc.join(timeout=2)
            self.assertFalse(proc.is_alive())
        finally:
            if proc.pid is not None and proc.is_alive():proc.kill();proc.join()
            if j.handle:j.close()
            if proc.pid is not None:proc.close()

    def test_wall_cancel_steps_output_and_recovery(self):
        got=self.call("deadline",wall=5000)
        self.assertEqual(got.diagnostic["code"],"I_TIME")
        self.assertIsNotNone(got.project_deadline_ns)
        self.assertLess(got.project_deadline_ns,got.hard_deadline_ns)
        with tempfile.TemporaryDirectory() as td:
            marker=Path(td)/"started"
            got=self.call("wait",others={"marker":str(marker)},cancel=marker.exists)
            self.assertEqual(got.diagnostic["code"],"I_HOST")
            self.assertTrue(marker.exists())
        for mode,code in (("steps","I_HOST"),("output","I_OUTPUT")):
            got=self.call(mode)
            self.assertEqual(got.diagnostic["code"],code)
            self.assertIsNone(got.payload)
            self.assertIsNone(self.call().diagnostic)

    def test_windows_publication_real_cli_and_actual_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);a=d/"minimal.arlb";a.write_bytes(ART);o=d/"report.json"
            args=[sys.executable,"-B","-m","arl6.g2","run","--artifact",str(a),
                  "--policy",str(R/"policy.test.json"),"--snapshot",str(R/"snapshot.json"),"--output",str(o)]
            got=subprocess.run(args,cwd=BASE,capture_output=True,timeout=30)
            self.assertEqual(got.returncode,0,(got.stdout,got.stderr))
            self.assertEqual(got.stdout,o.read_bytes())
            r=report.validate_report(got.stdout)
            self.assertEqual((r["overall"],r["resources"]["work"],r["resources"]["memory"]),("normal","57","7511"))
            rcpt=next(json.loads(x) for x in got.stderr.splitlines() if b'"commit_confirmed"' in x)
            self.assertGreater(int(rcpt["peak_job_commit_bytes"]),0)
            self.assertGreater(int(rcpt["peak_working_set_bytes"]),0)
            self.assertGreaterEqual(int(rcpt["wall_ms"]),int(rcpt["report_seal_sample_ms"]))
            self.assertFalse(list(d.glob(".arl6-pub-*")))

    def test_slow_first_and_final_fsync_and_late_link_under_job(self):
        for mode in ("slow-first","slow-second","late-link"):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as td:
                d=Path(td);dest=d/"target";marker=d/"entered"
                result=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--publication-probe",
                                       mode,str(dest),str(marker)],cwd=BASE,capture_output=True,timeout=25)
                self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
                obj=json.loads(result.stdout)
                self.assertEqual(obj["diagnostic"]["code"],"I_TIME")
                self.assertTrue(obj["marker"],obj)
                self.assertFalse(obj["flags"]&supervisor.STDOUT_ATTEMPTED)
                if mode=="late-link":
                    self.assertTrue(obj["flags"]&supervisor.FILE_ATTEMPTED)
                    self.assertTrue(dest.exists());self.assertEqual(dest.read_bytes(),ART)
                else:self.assertFalse(dest.exists())
                self.assertFalse(list(d.glob(".arl6-pub-*")))

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--publication-probe":
        sys.exit(probe_main(*sys.argv[2:]))
    unittest.main()

