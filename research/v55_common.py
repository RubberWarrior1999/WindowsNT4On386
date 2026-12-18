"""Five-hour NT4 system research; append-only evidence, unchanged R53 contracts."""
from v54_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib,WORK,LOCK
import v54_common as parent
from datetime import datetime,timezone
import sys
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v55'
PREV=ROOT/'performance-v52'

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))

def mutable(name,value):
    path=OUT/name;path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.tmp')
    temporary.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8');temporary.replace(path)

def budget(estimate=0,large=False):
    from storage_v50 import physical
    previous=parent.budget(0,large);total=0;seen=set()
    for p in list(OUT.rglob('*'))+list(ROOT.glob('*v55*')):
        if not p.is_file():continue
        info=p.stat();key=(info.st_dev,info.st_ino)
        if key not in seen:seen.add(key);total+=physical(p)
    charged=previous['combined_bound']+total+estimate+2_000_000
    assert charged<=14_950_000_000 and previous['free_bytes']-estimate>=25_000_000_000
    return dict(parent_v54_combined_bound=previous['combined_bound'],v55_physical_bytes=total,
        combined_bound=charged,metadata_and_shared_margin=2_000_000,estimate=estimate,
        free_bytes=previous['free_bytes'],budget_bytes=15_000_000_000,
        reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000)

def utcnow():return datetime.now(timezone.utc).isoformat()

def deadline_reached():
    session=read(OUT/'session.json')
    return datetime.now(timezone.utc)>=datetime.fromisoformat(session['deadline_UTC'])
