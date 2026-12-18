"""Fresh v56 authorization; no changes to expired runners or protected evidence."""
from v55_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib,WORK,LOCK,utcnow
import v55_common as parent
from datetime import datetime,timezone
import sys
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v56'
PREV=parent.PREV

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode())
def mutable(name,value):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True);t=p.with_name(p.name+'.tmp')
    t.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8');t.replace(p)
def budget(estimate=0,large=False):
    from storage_v50 import physical
    previous=parent.budget(0,large);seen=set();total=0
    for p in list(OUT.rglob('*'))+list(ROOT.glob('*v56*')):
        if not p.is_file():continue
        s=p.stat();key=(s.st_dev,s.st_ino)
        if key not in seen:seen.add(key);total+=physical(p)
    charged=previous['combined_bound']+total+estimate+2_000_000
    assert charged<=14_950_000_000 and previous['free_bytes']-estimate>=25_000_000_000
    return dict(parent_v55_bound=previous['combined_bound'],v56_physical_bytes=total,combined_bound=charged,
        free_bytes=previous['free_bytes'],estimate=estimate,budget_bytes=15_000_000_000,reserve_bytes=25_000_000_000)
def deadline_reached():return datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['deadline_UTC'])
def experiment_window_open():return datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])
