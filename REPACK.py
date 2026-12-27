"""Recreate this source archive byte-for-byte from the extracted, hash-checked tree.
Usage: python -B REPACK.py ../new-output.zip ; no external packages or private inputs."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_STORED
import hashlib, io, re, sys, stat
ROOT=Path(__file__).resolve().parent
def need(ok,why):
    if not ok:raise ValueError(why)
def main():
    need(len(sys.argv)==2,'supply a new output file outside the source directory')
    out=Path(sys.argv[1]).resolve();need(ROOT!=out and ROOT not in out.parents and not out.exists(),'a new path outside the source tree is required')
    mf=ROOT/'SHA256SUMS.txt';need(mf.is_file() and not mf.is_symlink(),'missing manifest')
    manifest=mf.read_bytes(); entries={}
    for row in manifest.decode('utf-8').splitlines():
        h,n=row.split('  ',1);need(re.fullmatch('[0-9a-f]{64}',h) and n!='SHA256SUMS.txt' and n not in entries,'bad hash or duplicate')
        need(n and not any(c in n for c in ('\\',':','\0')) and not any(s in ('.','..','') for s in n.split('/')),'unsafe path')
        p=ROOT/n;need(ROOT in p.resolve().parents and p.is_file() and not any(q.is_symlink() for q in (p,*p.parents) if q!=ROOT.parent),'invalid source file')
        b=p.read_bytes();need(hashlib.sha256(b).hexdigest()==h,'source mismatch: '+n);entries[n]=b
    entries[mf.name]=manifest;need(len(entries)==len({n.casefold() for n in entries}),'ambiguous Windows filename')
    # Only the manifest set is packaged; git metadata, local outputs and caches are never traversed.
    stream=io.BytesIO()
    with ZipFile(stream,'w',compression=ZIP_STORED,allowZip64=False) as z:
        for n,b in sorted(entries.items()):
            i=ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(0o100644<<16);i.compress_type=ZIP_STORED;z.writestr(i,b)
    blob=stream.getvalue()
    with ZipFile(io.BytesIO(blob)) as z:need(z.testzip() is None,'archive CRC')
    with out.open('xb') as f:f.write(blob)
    print(hashlib.sha256(blob).hexdigest(),out.name)
if __name__=='__main__': main()
