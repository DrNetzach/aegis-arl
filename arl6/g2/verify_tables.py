"""Independent ARLB table and byte-boundary validation (B2/B4.1).

Only the common M1 protocol validator and diagnostic record are reused; no frontend,
compiler, IR or interpreter is imported. Byte offsets are located from actual input.
"""
from __future__ import annotations
import json
import struct
from .. import data
from ..errors import ArlError

MAX_FILE=8*1024*1024
NAMES=("meta","const","func","rule","code")
BLANK=frozenset(chr(i) for i in [0x20,0xa0,0x1680,*range(0x2000,0x200b),0x202f,0x205f,0x3000])

def bad(code,path,byte=None):
    raise ArlError(code,"verify",path,byte=byte)

def position(raw:bytes, parts):
    """Locate a trusted canonical JSON value using a bounded-depth token scan.

    Missing paths return None. No decoded values or arbitrary malformed
    object keys are returned to diagnostics.
    """
    end=len(raw)
    target=tuple(parts)
    def string(i):
        i+=1
        while i<end:
            if raw[i]==34: return i+1
            if raw[i]==92: i+=1
            i+=1
        raise ValueError("unterminated canonical string")
    def walk(i,path,depth):
        if path==target: return i,i
        if i>=end or depth>32:raise ValueError("invalid canonical container")
        c=raw[i]
        if c==34:return string(i),None
        if c in (123,91):
            close=125 if c==123 else 93
            i+=1; idx=0
            if raw[i]==close:return i+1,None
            while True:
                if c==123:
                    q=string(i)
                    key=json.loads(raw[i:q])
                    if raw[q]!=58: raise ValueError("expected colon")
                    i=q+1
                else:key=str(idx)
                i,found=walk(i,path+(key,),depth+1)
                if found is not None:return i,found
                if raw[i]==close:return i+1,None
                if raw[i]!=44: raise ValueError("expected comma")
                i+=1;idx+=1
        while i<end and raw[i] not in b",]}": i+=1
        return i,None
    try:return walk(0,(),0)[1]
    except (ValueError,IndexError,AssertionError,UnicodeError):return None

class TableSet:
    def __init__(self,raw,guard):
        self.guard=guard
        guard.tick(1)
        if type(raw) is not bytes:bad("B_FORMAT","arlb")
        if len(raw)>MAX_FILE:bad("B_FORMAT","arlb")
        guard.tick(len(raw)+1)
        if len(raw)<4 or raw[:4]!=b"ARLB":bad("B_FORMAT","arlb/header/magic",0 if len(raw) else None)
        if len(raw)<32:bad("B_FORMAT","arlb/header")
        for pos,want,label in ((4,1,"container"),(5,0,"language_major"),(6,6,"language_minor"),(7,1,"isa")):
            if raw[pos]!=want:bad("V_VERSION","arlb/header/"+label,pos)
        total,*sizes=struct.unpack_from("<6I",raw,8)
        if total!=len(raw):bad("B_FORMAT","arlb/header/total",8)
        off=32;self.sections={};self.starts={}
        for i,(name,size) in enumerate(zip(NAMES,sizes)):
            if size>len(raw)-off:bad("B_FORMAT","arlb/header/"+name+"_size",12+4*i)
            self.starts[name]=off;self.sections[name]=raw[off:off+size];off+=size
        if off!=len(raw):bad("B_FORMAT","arlb/header/total",8)
        self.sizes=tuple(sizes)
        self.objs={}
        for name in NAMES[:-1]:
            # Size/depth and duplicate keys checked before conversion. M1 JCS
            # common validator is not the source compiler; offsets are rebased.
            payload=self.sections[name]
            guard.tick(len(payload)+1)
            try:
                self.objs[name]=data.load_json(payload,limit=MAX_FILE,code="B_FORMAT",phase="verify",path="arlb/"+name)
            except ArlError as e:
                bad(e.code,e.path,None if e.byte is None else self.starts[name]+e.byte)
        self.meta=self.objs["meta"]
        self.c=self.objs["const"]
        self.f=self.objs["func"]
        self.r=self.objs["rule"]
        self.code=self.sections["code"]
        self._shape()
    def error(self,path,code="B_FORMAT"):
        # Locate the deepest existing canonical JSON value (a missing field has
        # no own byte position). The diagnostic path remains precise.
        parts=path.split("/")
        if len(parts)<2 or parts[0]!="arlb" or parts[1] not in self.sections:
            bad(code,path)
        name=parts[1];rest=parts[2:];raw=self.sections[name]
        self.guard.tick(len(raw)+1)
        pos=position(raw,rest)
        bad(code,path,None if pos is None else self.starts[name]+pos)
    def obj(self,x,keys,p):
        self.guard.tick(1)
        if type(x)is not dict:self.error(p)
        if set(x)-set(keys):self.error(p)
        for k in sorted(set(keys)-set(x)):self.error(p+"/"+k)
    def arr(self,x,lo,hi,p):
        self.guard.tick(1)
        if type(x)is not list or not lo<=len(x)<=hi:self.error(p)
    def int(self,x,lo,hi,p):
        if type(x)is not int or not lo<=x<=hi:self.error(p)
    def enum(self,x,values,p):
        if type(x)is not str or x not in values:self.error(p)
    def name(self,x,style,p):
        if not data._name(x,style):self.error(p)
    def ascending(self,x,p):
        for i in range(1,len(x)):
            self.guard.tick(1)
            if x[i-1]>=x[i]:self.error(p+"/"+str(i))
    def typeno(self,x,p):
        self.int(x,0,len(self.types)-1,p)
    def _shape(self):
        m=self.meta
        self.obj(m,("project","types"),"arlb/meta")
        # M1 structural project validator has no AST/source dependency here,
        # never treats embedded source digest as independently checked bytes.
        # M1 repeats canonical comparisons and validates its bounded module graph.
        self.guard.tick(3*len(self.sections["meta"])+1)
        try:
            self.project=data.validate_project(m["project"],None,embedded=True,check_graph=True)
        except ArlError as e:
            # Header/project versions are specific; other embedded table
            # structure/lock failures are B_FORMAT, never frontend diagnostics.
            self.error("arlb/meta/"+e.path, "V_VERSION" if e.code=="M_VERSION" else "B_FORMAT")
        p=self.project
        self.entry=next(i for i,x in enumerate(p["modules"]) if x["path"]==p["entry"])
        self.types=m["types"]
        self.arr(self.types,1,1024,"arlb/meta/types")
        for i,t in enumerate(self.types):
            self.guard.tick(1)
            if not data._isstr(t,data.TYPE_RE):self.error(f"arlb/meta/types/{i}")
        self.arr(self.c,0,65535,"arlb/const")
        for i,c in enumerate(self.c):
            path=f"arlb/const/{i}"
            self.obj(c,("type","value"),path)
            self.typeno(c["type"],path+"/type")
            ty=self.types[c["type"]]
            if len(data.type_parts(ty))!=1:self.error(path+"/type")
            v=c["value"]
            if v is None and ty=="bool":continue
            try:data.validate_value(ty,v,p=path+"/value",fail=self.error)
            except ValueError:self.error(path+"/value")
        self.arr(self.f,1,5248,"arlb/func")
        off=0;mcount=len(p["modules"])
        for i,f in enumerate(self.f):
            path=f"arlb/func/{i}"
            self.obj(f,("module","name","kind","export","params","locals","result","maxStack","offset","size"),path)
            self.int(f["module"],0,mcount-1,path+"/module")
            style=p["modules"][f["module"]]["style"]
            self.enum(f["kind"],("fn","test","guard"),path+"/kind")
            if type(f["export"])is not bool:self.error(path+"/export")
            if f["kind"]=="fn":self.name(f["name"],style,path+"/name")
            else:
                name=f["name"]
                if type(name)is not str or name.count(".")!=1:self.error(path+"/name")
                rid,label=name.split(".")
                if not data._name(rid,style):self.error(path+"/name")
                if f["kind"]=="guard":
                    if label!="applies":self.error(path+"/name")
                elif not data._name(label,style):self.error(path+"/name")
                if f["export"]:self.error(path+"/export")
                if f["module"]!=self.entry:self.error(path+"/module")
            self.typeno(f["result"],path+"/result")
            if f["kind"]!="fn" and self.types[f["result"]]!="bool":self.error(path+"/result")
            # Params/locals L3 bounds belong B4.4. B4.1 checks shape and
            # correspondence only; no allocation can exceed bytes/JSON limit.
            self.arr(f["locals"],0,2147483647,path+"/locals")
            self.int(f["params"],0,len(f["locals"]),path+"/params")
            if f["kind"]!="fn" and f["locals"]:self.error(path+"/locals")
            for k,l in enumerate(f["locals"]):
                lp=path+"/locals/"+str(k)
                self.obj(l,("type","mode"),lp)
                self.typeno(l["type"],lp+"/type")
                self.enum(l["mode"],("param","let","var","iter"),lp+"/mode")
                if (k<f["params"])!=(l["mode"]=="param"):self.error(lp+"/mode")
            self.int(f["maxStack"],1,256,path+"/maxStack")
            self.int(f["offset"],0,len(self.code),path+"/offset")
            if f["offset"]!=off:self.error(path+"/offset")
            self.int(f["size"],1,65535,path+"/size")
            if f["size"]>len(self.code)-off:self.error(path+"/size")
            off+=f["size"]
        if off!=len(self.code):self.error("arlb/func")
        self.arr(self.r,1,128,"arlb/rule")
        for i,r in enumerate(self.r):
            path=f"arlb/rule/{i}";style=p["style"]
            self.obj(r,("id","guard","branches","otherwise","uncertain","fields"),path)
            self.name(r["id"],style,path+"/id")
            if r["guard"] is not None:self.int(r["guard"],0,len(self.f)-1,path+"/guard")
            self.arr(r["branches"],1,32,path+"/branches")
            for k,b in enumerate(r["branches"]):
                bp=path+"/branches/"+str(k)
                self.obj(b,("label","test","outcome"),bp)
                self.name(b["label"],style,bp+"/label")
                self.int(b["test"],0,len(self.f)-1,bp+"/test")
                self._outcome(b["outcome"],bp+"/outcome")
            self.ascending([b["label"] for b in r["branches"]],path+"/branches")
            self._outcome(r["otherwise"],path+"/otherwise")
            self._outcome(r["uncertain"],path+"/uncertain",True)
            self.arr(r["fields"],0,256,path+"/fields")
            for k,field in enumerate(r["fields"]):self.int(field,0,len(p["fields"])-1,path+"/fields/"+str(k))
            self.ascending(r["fields"],path+"/fields")
        # Individual ID/role binding and canonical function sequence checked later.
    def _outcome(self,x,path,uncertain=False):
        self.obj(x,("verdict","reason"),path)
        self.enum(x["verdict"],("unknown",) if uncertain else ("normal","abnormal","unknown"),path+"/verdict")
        reason=x["reason"]
        if (type(reason)is not str or not 1<=len(reason)<=256 or all(c in BLANK for c in reason)
                or not data._string_ok(reason)):self.error(path+"/reason")

