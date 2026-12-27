import io
import json
from pathlib import Path
import struct
import unittest
from arl6.legacy_stream import serve

class BoundedStream(unittest.TestCase):
    def test_arity_and_empty_stream(self):
        self.assertEqual(serve(io.BytesIO(),io.BytesIO(),"--text6","rust"),64)
        self.assertEqual(serve(io.BytesIO(),io.BytesIO(),"--text5","rust"),0)
        for backend in ("python","python-fixture"):
            sink=io.BytesIO()
            self.assertEqual(serve(io.BytesIO(b"x"),sink,"--text5",backend),64)
            self.assertEqual(sink.getvalue(),b"")
    def test_semantic_error_is_recoverable_but_bad_header_ends_stream(self):
        from test_compat import VECTORS, READ, results
        good=bytes.fromhex(READ(VECTORS/"migration.jsonl")[0]["frame5"])
        bad=struct.pack(">III",0,0,0)
        rg, cg=results(good,"--text5"); rb, cb=results(bad,"--text5")
        self.assertIsNone(rg["error_code"])
        self.assertIsNotNone(rb["error_code"])
        class Chunked(io.BytesIO):
            def read(self, n=-1):
                return super().read(min(n,3))
        for mode in ("rust",):
            sink=io.BytesIO()
            rc=serve(Chunked(bad+good+b"\x00"),sink,"--text5",mode)
            self.assertEqual(rc,2)
            first,second,fatal=sink.getvalue().splitlines(keepends=True)
            self.assertEqual((first,second),(cb,cg))
            obj=json.loads(fatal)
            self.assertEqual((obj["error_code"],obj["diagnostic"]),("truncated_frame",{"path":"frame","byte":None}))
    def test_component_limits_are_diagnosed_before_body_reads(self):
        for sizes,path in [((32769,65537,262145),"registry"),((1,65537,262145),"policy"),((1,1,262145),"evidence")]:
            sink=io.BytesIO(); header=struct.pack(">III",*sizes)
            rc=serve(io.BytesIO(header),sink,"--ast5","rust")
            r=json.loads(sink.getvalue())
            self.assertEqual((rc,r["error_code"],r["diagnostic"]),(2,"limit_exceeded",{"path":path,"byte":None}))
    def test_output_io_error(self):
        class Broken(io.BytesIO):
            def write(self, data):
                raise OSError()
        self.assertEqual(serve(io.BytesIO(b"x"),Broken(),"--text5","rust"),74)

