"""Fresh eight-hour v57 authorization; sealed parents and their deadlines unchanged."""
from v56_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib,WORK,LOCK,utcnow
import v56_common as parent
from datetime import datetime,timezone
import sys
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v57'
PREV=parent.PREV


def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))


def mutable(name,value):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name(p.name+'.tmp')
    tmp.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8');tmp.replace(p)


def append_bytes(path,marker,body):
    if marker.encode('utf-8')not in path.read_bytes():
        with path.open('ab')as f:f.write(('\n\n'+marker+'\n'+body+'\n').encode('utf-8'))


def budget(estimate=0,large=False):
    from storage_v50 import physical
    previous=parent.budget(0,large);total=0;seen=set()
    for p in list(OUT.rglob('*'))+list(ROOT.glob('*v57*')):
        if not p.is_file():continue
        s=p.stat();key=s.st_dev,s.st_ino
        if key not in seen:seen.add(key);total+=physical(p)
    combined=previous['combined_bound']+total+estimate+2_000_000
    assert combined<=14_950_000_000 and previous['free_bytes']-estimate>=25_000_000_000
    return dict(parent_v56_bound=previous['combined_bound'],v57_physical_bytes=total,combined_bound=combined,
        free_bytes=previous['free_bytes'],estimate=estimate,budget_bytes=15_000_000_000,reserve_bytes=25_000_000_000,
        freeze_large_below_bytes=35_000_000_000)


def deadline_reached():return datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['deadline_UTC'])


def experiment_window_open():return datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])
