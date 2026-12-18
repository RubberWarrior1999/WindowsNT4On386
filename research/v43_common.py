"""Experimental v43 destinations, streaming hashes and immutable evidence."""
from pathlib import Path
import json,hashlib,sys,os,struct
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v43'
OUT.mkdir(exist_ok=True)
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def put(p,data):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():assert p.read_bytes()==data,('Immutable output differs',p);return
    tmp=p.with_name(p.name+'.publishing');assert not tmp.exists();tmp.write_bytes(data);os.rename(tmp,p)
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode())
def fast_pe(raw):
    p=pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,3,5,6,10,13]);return p
