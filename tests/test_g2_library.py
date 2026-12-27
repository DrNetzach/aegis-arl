"""G2 pure-value checks against independent exact arithmetic and fixed oracles."""
import unittest
from fractions import Fraction
from itertools import product
from math import floor,ceil
from random import Random
from dataclasses import FrozenInstanceError

from arl6.g2 import library as V
from arl6.errors import ArlError

K=V.known
U=V.unknown

class LibraryTests(unittest.TestCase):
    def same(self,v,t,d):
        self.assertEqual((v.type,v.data,v.known),(t,d,d is not None))

    def error(self,code,func,*a,**kw):
        with self.assertRaises(ArlError) as caught: func(*a,**kw)
        self.assertEqual(caught.exception.code,code)

    def test_integer_four_domains_fraction_oracle(self):
        bounds={"i32":(-2**31,2**31-1),"u32":(0,2**32-1),
                "i64":(-2**63,2**63-1),"u64":(0,2**64-1)}
        for t,(lo,hi) in bounds.items():
            vals=sorted({i for i in (lo,lo+1,-5,-3,-1,0,1,2,5,hi-1,hi) if lo<=i<=hi})
            for a,b,op in product(vals,vals,"+-*/%"):
                x,y=K(t,a),K(t,b)
                if op in "/%" and b==0:
                    self.error("E_ZERO",V.binary,op,x,y);continue
                q=int(Fraction(a,b)) if b else 0
                ans={"+":a+b,"-":a-b,"*":a*b,"/":q,"%":a-q*b}[op]
                if not lo<=ans<=hi or op in "/%" and not lo<=q<=hi:
                    self.error("E_OVERFLOW",V.binary,op,x,y)
                else:self.same(V.binary(op,x,y),t,ans)
        for t in ("i32","i64"):
            self.error("E_OVERFLOW",V.unary,"-",K(t,bounds[t][0]))

    def test_fixed_all_scale_combinations_exact_oracle(self):
        rng=Random(240622)
        lo,hi=-2**63,2**63-1
        modes={"exact":int,"zero":int,"floor":floor,"ceil":ceil,"half_even":round}
        for s,u,t in product(range(10),repeat=3):
            a=rng.choice([lo,hi,-125,-15,-1,0,1,15,125,rng.randint(lo,hi)])
            b=rng.choice([lo,hi,-125,-15,-1,0,1,15,125,rng.randint(lo,hi)])
            ft,gt=f"fixed<{s}>",f"fixed<{u}>"
            x,y=K(ft,a),K(gt,b); fa,fb=Fraction(a,10**s),Fraction(b,10**u)
            self.same(V.builtin(0x0b,(x,y)),"i32",(fa>fb)-(fa<fb))
            for op,mode in product((8,9,10),modes):
                args=(x,) if op==8 else (x,y)
                if op==10 and b==0:
                    self.error("E_ZERO",V.builtin,op,args,t=t,m=mode);continue
                f=(fa if op==8 else fa*fb if op==9 else fa/fb)*10**t
                result=modes[mode](f)
                if mode=="exact" and f.denominator!=1:
                    self.error("E_INEXACT",V.builtin,op,args,t=t,m=mode)
                elif not lo<=result<=hi:
                    self.error("E_OVERFLOW",V.builtin,op,args,t=t,m=mode)
                else:self.same(V.builtin(op,args,t=t,m=mode),f"fixed<{t}>",result)

    def test_k3_and_unknown_fault_priority(self):
        vals={"T":K("bool",True),"F":K("bool",False),"U":U("bool")}
        cases=list(product("TFU",repeat=2))
        for op,table in (("and","TFUFFFUFU"),("or","TTTTFUTUU")):
            self.assertEqual("".join(V.truth(V.binary(op,vals[a],vals[b])) for a,b in cases),table)
        self.assertEqual("".join(V.truth(V.unary("not",vals[v])) for v in "TFU"),"FTU")
        self.error("E_ZERO",V.binary,"/",U("i32"),K("i32",0))
        self.error("E_ZERO",V.binary,"%",U("i64"),K("i64",0))
        self.error("E_ZERO",V.builtin,10,[U("fixed<0>"),K("fixed<1>",0)],t=1,m="half_even")
        self.same(V.binary("/",K("i32",7),U("i32")),"i32",None)
        self.same(V.binary("==",U("verdict"),U("verdict")),"bool",None)
        self.same(V.binary("==",K("verdict","unknown"),K("verdict","unknown")),"bool",True)
        self.assertTrue(K("verdict","unknown").known)

    def test_all_18_builtin_ids_known_and_unknown_output_types(self):
        i64=K("i64",2); string=K("string","é😀")
        l=V.make("list<i32>",[K("i32",3)])
        mp=V.make("map<string,bool>",[K("string","k"),K("bool",False)])
        seven=K("fixed<1>",7); fifth=K("fixed<2>",5)
        cases=[
          (1,[i64],{},"i32",2),(2,[i64],{},"i64",2),(3,[i64],{},"u32",2),(4,[i64],{},"u64",2),
          (5,[K("string","-42")],{},"i64",-42),(6,[i64],{"t":2},"fixed<2>",2),
          (7,[seven],{},"i64",7),(8,[seven],{"t":2,"m":0},"fixed<2>",70),
          (9,[seven,fifth],{"t":3,"m":0},"fixed<3>",35),
          (10,[seven,fifth],{"t":2,"m":0},"fixed<2>",1400),(11,[seven,fifth],{},"i32",1),
          (0x10,[string],{},"i64",2),(0x11,[string],{},"bytes","é😀".encode()),
          (0x12,[K("bytes","é😀".encode())],{},"string","é😀"),
          (0x13,[string,K("string","a")],{},"string","é😀a"),
          (0x20,[l,K("i64",0)],{},"i32",3),(0x21,[mp,K("string","k")],{},"bool",False),
          (0x22,[mp,K("string","k")],{},"bool",True)]
        self.assertEqual(len(cases),18)
        for i,args,kw,out,val in cases:
            self.same(V.builtin(i,args,**kw),out,val)
            for j in range(len(args)):
                test=args.copy(); test[j]=U(test[j].type)
                self.same(V.builtin(i,test,**kw),out,None)
        self.error("E_CAST",V.builtin,1,[K("u64",2**31)])
        self.error("E_CAST",V.builtin,3,[K("i64",-1)])
        for text in ("-0","+1","01","1 "," 1","1.0","١",""):
            self.error("E_PARSE",V.builtin,5,[K("string",text)])
        self.error("E_CAST",V.builtin,5,[K("string","1"*4096)])
        for n in (-2**63,2**63-1): self.same(V.builtin(5,[K("string",str(n))]),"i64",n)

    def test_containers_order_duplicate_unknown_priority_and_indices(self):
        q=V.make("set<verdict>",[K("verdict","unknown"),K("verdict","normal"),K("verdict","abnormal")])
        self.assertEqual(V.encode_value(q),["normal","abnormal","unknown"])
        b=V.make("set<bytes>",[K("bytes",b'\xff'),K("bytes",b'a\x00'),K("bytes",b'a')])
        self.assertEqual(V.encode_value(b),["61","6100","ff"])
        m=V.make("map<i32,string>",[K("i32",2),K("string","b"),K("i32",-1),K("string","a")])
        self.assertEqual(V.encode_value(m),[["-1","a"],["2","b"]])
        self.error("E_DUP",V.make,"set<i32>",[K("i32",7),U("i32"),K("i32",7)])
        self.error("E_DUP",V.make,"map<i32,bool>",[K("i32",1),U("bool"),U("i32"),K("bool",True),K("i32",1),K("bool",False)])
        self.same(V.make("map<i32,bool>",[K("i32",1),U("bool")]),"map<i32,bool>",None)
        v=V.make("list<i32>",[K("i32",1),K("i32",1)])
        self.assertEqual(V.encode_value(v),["1","1"])
        self.assertEqual(len(V.make("list<i32>",[K("i32",1)]*4096).data),4096)
        self.error("E_SIZE",V.make,"list<i32>",[K("i32",1)]*4097)
        for ix in (-1,4096): self.error("E_INDEX",V.builtin,0x20,[U("list<i32>"),K("i64",ix)])
        self.same(V.builtin(0x20,[U("list<i32>"),K("i64",4095)]),"i32",None)
        self.error("E_INDEX",V.builtin,0x20,[V.make("list<i32>",[]),U("i64")])
        self.error("E_INDEX",V.builtin,0x20,[v,K("i64",2)])
        self.error("E_KEY",V.builtin,0x21,[V.make("map<i32,string>",[]),U("i32")])
        self.error("E_KEY",V.builtin,0x21,[m,K("i32",7)])
        self.same(V.builtin(0x22,[m,K("i32",7)]),"bool",False)

    def test_text_sizes_strict_decode_and_payload(self):
        for raw in (b'\xc0\x80',b'\xed\xa0\x80',b'\xef\xbb\xbf',b'abc\x00',b'\x0a'):
            self.error("E_TEXT",V.builtin,0x12,[K("bytes",raw)])
        self.error("E_SIZE",V.builtin,0x12,[K("bytes",b"x"*4097)])
        self.error("E_SIZE",V.builtin,0x13,[K("bytes",b"x"*8192),K("bytes",b"x")])
        self.error("E_SIZE",V.builtin,0x13,[K("string","😀"*2048),K("string","a")])
        self.same(V.builtin(0x12,[K("bytes",b"")]),"string","")
        m=V.make("map<i32,string>",[K("i32",7),K("string","é😀")])
        self.assertEqual(V.payload(m),32+4+6)
        self.assertEqual(V.payload(U("map<i32,string>")),0)
        self.assertEqual(V.payload(K("verdict","unknown")),1)

    def test_wire_strictness_immutability(self):
        for t,wire in (("u64",str(2**64-1)),("i32",str(-2**31)),("fixed<9>","-1"),
                       ("bytes","00ff"),("bool",False),("verdict","unknown"),
                       ("list<string>",["x","x"]),("set<i32>",["-1","2"]),
                       ("map<bool,bytes>",[[False,"00"],[True,"ff"]])):
            x=V.decode_value(t,wire)
            self.assertEqual(V.encode_value(x),wire)
            with self.assertRaises(FrozenInstanceError): x.data=None
        self.assertEqual(V.truth(V.decode_value("bool",None)),"U")
        for t,w in (("i32","-0"),("i32","2147483648"),("u64","-1"),("bytes","FF"),("list<i32>",["01"]),
                    ("set<i32>",["2","1"]),("set<i32>",["1","1"]),("list<bool>",[None]),("verdict",None)):
            self.error("E_INTERNAL",V.decode_value,t,w)
        self.error("E_INTERNAL",V.known,"list<i32>",[K("i32",1)])

if __name__=="__main__": unittest.main()

