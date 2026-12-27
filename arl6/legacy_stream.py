"""Explicit historic arl.frame/2 streaming facade. No 0.6 detection or fallback.

python -B -m arl6.legacy_stream --text5 --backend rust < frames.bin
Only the supervised native Rust compatibility runtime can serve input streams.
A semantic error is an old report and the next frame may be read. A framing error
emits the old diagnostic and terminates with 2. ABI: no greeting/version tag.
"""
import json
import struct
import sys
from .compat import CAPS, MODES, BACKENDS, legacy_wire, LegacyControllerError, LegacyUnavailable

def _exact(stream, n):
    out=bytearray()
    while len(out)<n:
        piece=stream.read(n-len(out))
        if not piece:
            break
        out.extend(piece)
    return bytes(out)

def _fatal(code, path):
    # Same byte representation as ref.empty and native typed::error. This fixed
    # response does not echo the lengths, payload, host paths or exception text.
    value={"schema":"arl.synthetic-result/2","error_code":code,"diagnostic":{"path":path,"byte":None},
           "rules":[],"keys":{},"evidence":{},"overall":"unknown",
           "counts":{"baseline_met":0,"review":0,"unknown":0},"skipped":0,"reason":None,
           "versions":{"logic":"k3-missing/1","semantics":"arl-research/0.5"}}
    return json.dumps(value,separators=(",",":"),sort_keys=True).encode()+b"\n"

def serve(inp, out, mode, backend):
    if mode not in MODES or backend not in BACKENDS:
        return 64
    try:
        while True:
            header=_exact(inp,12)
            if not header:
                return 0
            if len(header)!=12:
                reply=_fatal("truncated_frame","frame")
            else:
                sizes=struct.unpack(">III",header)
                bad=next((k for k,n,cap in zip(("registry","policy","evidence"),sizes,CAPS) if n>cap),None)
                if bad is not None:
                    reply=_fatal("limit_exceeded",bad)
                else:
                    payload=_exact(inp,sum(sizes))
                    if len(payload)==sum(sizes):
                        out.write(legacy_wire(header+payload,mode=mode,backend=backend))
                        out.flush()
                        continue
                    reply=_fatal("truncated_frame","frame")
            out.write(reply)
            out.flush()
            return 2
    except LegacyUnavailable:
        return 69
    except (OSError,LegacyControllerError):
        return 74

def main(args):
    if len(args)!=3 or args[1]!="--backend":
        return 64
    return serve(sys.stdin.buffer,sys.stdout.buffer,args[0],args[2])

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))

