"""Eight-hour v58 authorization; all sealed v57 evidence remains immutable."""
from v57_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib,WORK,LOCK,utcnow,append_bytes
import v57_common as parent
from datetime import datetime,timezone,timedelta
import sys,time
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v58'
PARENT=ROOT/'performance-v57'
PREV=parent.PREV


def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))


def mutable(name,value):
    path=OUT/name;path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_name(path.name+'.tmp-'+str(os.getpid()))
    for attempt in range(6):
        try:
            temp.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8');temp.replace(path);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))


def budget(estimate=0,large=False):
    from storage_v50 import physical
    old=parent.budget(0,large);total=0;seen=set()
    for path in list(OUT.rglob('*'))+list(ROOT.glob('*v58*')):
        if not path.is_file():continue
        stat=path.stat();key=stat.st_dev,stat.st_ino
        if key not in seen:seen.add(key);total+=physical(path)
    combined=old['combined_bound']+total+estimate+2_000_000
    assert combined<=14_950_000_000 and old['free_bytes']-estimate>=25_000_000_000
    if large:assert old['free_bytes']>=35_000_000_000
    return dict(parent_v57_bound=old['combined_bound'],v58_physical_bytes=total,combined_bound=combined,
        free_bytes=old['free_bytes'],estimate=estimate,budget_bytes=15_000_000_000,reserve_bytes=25_000_000_000,
        freeze_large_below_bytes=35_000_000_000)


def deadline_reached():return datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['deadline_UTC'])


def experiment_window_open():return datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])


def resumption_verified():return(OUT/'parent-resumption.json').exists()and read(OUT/'parent-resumption.json')['passed']
