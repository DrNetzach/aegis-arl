"""G2 host: explicit test authorization, immutable binding and M4 witnesses."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json
import unittest
from unittest.mock import patch

from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import host
from arl6.g2.verifier import verify
from arl6.g2.library import truth

R=Path(__file__).resolve().parents[1]/"fixtures/r3"

def policy_for(project):
    # Explicit synthetic authorization from frozen fixture, not production policy.
    p={"mode":"test","decision_ms":"1010","grants":[list(g) for g in sorted(data.requested_grants(project))],
       "limits":dict(project["budget"])}
    if project["database"] is not None:p["database"]=data.thaw(project["database"])
    return p

class HostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=bytes.fromhex((R/"minimal.arlb.hex").read_text())
        cls.program=verify(cls.raw)
        cls.snap=json.loads((R/"snapshot.json").read_bytes())
        cls.policy=json.loads((R/"policy.test.json").read_bytes())

    def fails(self,code,phase,path,fn,*args):
        with self.assertRaises(ArlError) as e: fn(*args)
        self.assertEqual((e.exception.code,e.exception.phase,e.exception.path),(code,phase,path))

    def bind(self,s=None,p=None,program=None):
        return host.authorize(program or self.program,deepcopy(self.policy if p is None else p)).bind_snapshot(
            deepcopy(self.snap if s is None else s))

    def test_verified_identity_and_canonical_input_only(self):
        for bad in (self.raw,{"project":self.program.project},replace(self.program)):
            self.fails("P_DENIED","authorize","project",host.authorize,bad,self.policy)
        self.fails("P_DENIED","authorize","project",host.authorize,self.program,
                   data.canonical(self.policy)+b'\n')
        s=host.authorize(self.program,data.canonical(self.policy))
        b=s.bind_snapshot(data.canonical(self.snap))
        self.assertEqual(b.project_id,self.program.project_id)
        self.assertEqual(b.artifact_id,data.digest(self.raw))
        self.assertEqual(b.snapshot_id,data.digest(data.canonical(self.snap)))
        self.assertEqual(b.snapshot_size,len(data.canonical(self.snap)))
        self.assertEqual(b.row_count,1)
        self.assertEqual(b.policy_id,data.digest(data.canonical(self.policy)))
        self.assertEqual(b.as_of_ms,"1010")

    def test_n4_precheck_order_and_no_snapshot_access(self):
        cases=[
          (None,"P_DENIED","project"),
          ({"mode":"current"},"P_DENIED","project"),
          (dict(self.policy,mode="historical"),"P_DENIED","project"),
          (dict(self.policy,expires_ms="1010",grants=[],limits=None),"P_DENIED","project"),
          (dict(self.policy,adapter="2",grants=[],limits=None),"M_VERSION","project/adapter"),
          (dict(self.policy,database={"version":"1","digest":"sha256:"+"0"*64},grants=[],limits=None),"P_DENIED","project/database"),
          (dict(self.policy,grants=[],limits=None),"P_DENIED","project/fields"),
          (dict(self.policy,grants=[["env.read","flag","bool","fixture.alpha","fixture.check","2"]],limits=None),
              "M_VERSION","project/adapter"),
          (dict(self.policy,grants=self.policy["grants"]*2),"P_DENIED","project/fields"),
          (dict(self.policy,limits=None),"P_BUDGET","project/budget"),
          (dict(self.policy,limits=dict(self.policy["limits"],work="0")),"P_BUDGET","project/budget/work"),
          (dict(self.policy,limits=dict(self.policy["limits"],memory=0,wall_ms="bad")),"P_BUDGET","project/budget/memory"),
          (dict(self.policy,limits=dict(self.policy["limits"],work=0.5)),"P_BUDGET","project/budget/work"),
        ]
        for p,code,path in cases:
            with self.subTest(code=code,path=path):
                with patch("arl6.g2.host.data.validate_snapshot") as forbidden:
                    self.fails(code,"authorize",path,host.authorize,self.program,p)
                    forbidden.assert_not_called()
        called=[]
        def loader(): called.append(1); return self.snap
        sess=host.authorize(self.program,self.policy)
        self.fails("N_SCHEMA","snapshot","snapshot",sess.bind_snapshot,loader)
        self.assertFalse(called)
        self.fails("P_DENIED","authorize","project",sess.bind_snapshot,self.snap)

    def test_freeze_policy_snapshot_and_same_round_once(self):
        p=deepcopy(self.policy);p["limits"]["work"]="99"
        s=host.authorize(self.program,p)
        p["limits"]["work"]="1";p["grants"].clear()
        self.assertEqual(s.limits["work"],"99")
        old=deepcopy(self.snap); b=s.bind_snapshot(old)
        old["rows"][0]["value"]=False
        old["rows"][0]["ref"]="E9999"
        self.assertEqual(b.evidence[0]["rows"][0]["ref"],"E0001")
        self.assertNotIn("value",b.evidence[0]["rows"][0])
        with self.assertRaises(TypeError): b.evidence[0]["reason"]="missing"
        with self.assertRaises(TypeError): b.project["fields"][0]["key"]="other"
        self.fails("P_DENIED","authorize","project",s.bind_snapshot,self.snap)
        r=host.claim(b)
        self.assertEqual((truth(r.read(0)),truth(r.missing(0))),("T","F"))
        self.assertIs(r.read(0),r.read(0))
        self.assertIs(r.missing(0),r.missing(0))
        self.fails("P_DENIED","authorize","project",host.claim,b)
        self.fails("P_DENIED","authorize","project",host.claim,r)
        self.fails("E_INTERNAL","execute","report",r.read,True)
        self.fails("E_INTERNAL","execute","report",r.missing,1)

    def test_cannot_forge_splice_or_rebind(self):
        a=host.authorize(self.program,self.policy)
        self.fails("P_DENIED","authorize","project",replace(a).bind_snapshot,self.snap)
        b=a.bind_snapshot(self.snap)
        self.fails("P_DENIED","authorize","project",host.claim,replace(b))
        c=host.authorize(self.program,dict(self.policy,limits=dict(self.policy["limits"],work="3")))
        d=c.bind_snapshot(self.snap)
        self.fails("P_DENIED","authorize","project",host.claim,replace(b,_session=c))
        # Controlled in-process identity tamper: the genuine object registry
        # must still reject replacing a session/authorization with another.
        object.__setattr__(b,"_session",c)
        self.fails("P_DENIED","authorize","project",host.claim,b)
        e=host.authorize(self.program,self.policy)
        fresh=e.bind_snapshot(self.snap)
        object.__setattr__(e,"_authorization",c._authorization)
        self.fails("P_DENIED","authorize","project",host.claim,fresh)
        self.assertEqual(truth(host.claim(d).read(0)),"T")
        bogus=deepcopy(self.snap);bogus["project"]="sha256:"+"0"*64
        self.fails("M_LOCK","snapshot","snapshot/project",host.authorize(self.program,self.policy).bind_snapshot,bogus)
        old=data.thaw(data.validate_snapshot(self.program.project,self.snap))
        self.fails("M_LOCK","snapshot","snapshot/project",host.authorize(self.program,self.policy).bind_snapshot,old)

    def test_missing_stale_conflict_unavailable_and_precise_reads(self):
        base=self.snap["rows"][0]
        missing=deepcopy(self.snap);missing["rows"]=[]
        stale=deepcopy(self.snap);stale["as_of_ms"]="1011"
        conflict=deepcopy(stale);conflict["rows"].append(dict(base,ref="E0002",value=False))
        unavailable=deepcopy(self.snap)
        unavailable["rows"].append(dict(base,ref="E0002",state="unsupported",value=None,seen=0,total=None))
        identical=deepcopy(self.snap);identical["rows"].append(dict(base,ref="E0002"))
        cases=[(missing,"missing","U","T"),(stale,"stale","U","U"),(conflict,"conflict","U","U"),
               (unavailable,"unavailable","U","U"),(identical,"known","T","F"),(self.snap,"known","T","F")]
        for snap,reason,read,miss in cases:
            b=self.bind(s=snap)
            self.assertEqual(b.evidence[0]["reason"],reason)
            self.assertEqual([r["ref"] for r in b.evidence[0]["rows"]],[r["ref"] for r in snap["rows"]])
            inp=host.claim(b)
            self.assertEqual((truth(inp.read(0)),truth(inp.missing(0))),(read,miss))

    def test_partial_preserved_and_invalid_record_wins(self):
        from arl6.g2.compiler import compile_source
        from arl6.g2 import vm
        rows=[json.loads(line) for line in (R/"source.jsonl").read_bytes().splitlines()]
        case=next(row for row in rows if row["id"]=="M4-partial")
        v=verify(compile_source(case["project"],{case["project"]["entry"]:case["source"].encode()}))
        p=policy_for(v.project); snap=case["snapshot"]
        observed=deepcopy(snap)
        observed["rows"][0].update(state="observed",seen=2,total=2,value=["1","2"])
        with patch("arl6.g2.host.decode_value",wraps=host.decode_value) as convert:
            shared=host.claim(host.authorize(v,p).bind_snapshot(observed))
            x=shared.read(0)
            self.assertEqual([item.data for item in x.data],[1,2])
            for _ in range(8): self.assertIs(x,shared.read(0))
            self.assertEqual(convert.call_count,1)
        b=host.authorize(v,p).bind_snapshot(data.canonical(snap))
        self.assertTrue(b.partial)
        self.assertEqual((b.evidence[0]["reason"],b.evidence[0]["rows"][0]["seen"],
                          b.evidence[0]["rows"][0]["total"]),("partial",1,2))
        inp=host.claim(b)
        self.fails("I_PARTIAL","snapshot","snapshot",inp.read,0)
        self.fails("I_PARTIAL","snapshot","snapshot",inp.missing,0)
        result=vm.run(host.authorize(v,p).bind_snapshot(data.canonical(snap)))
        self.assertEqual((result["status"],result["overall"],result["reason"]),("incomplete","unknown","I_PARTIAL"))
        self.assertEqual((result["rules"],result["resources"]["work"],result["resources"]["memory"]),([],"0","0"))
        invalid=deepcopy(snap)
        invalid["rows"].append(dict(snap["rows"][0],ref="E0002",source="fixture.other"))
        self.fails("N_SOURCE","snapshot","snapshot/rows/1/source",host.authorize(v,p).bind_snapshot,invalid)

if __name__=="__main__": unittest.main()

