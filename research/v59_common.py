"""Five-hour v59 authorization; prior receipts and runners remain immutable."""
from v58_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib,WORK,LOCK,utcnow,append_bytes
import v58_common as parent
from datetime import datetime,timezone,timedelta
import sys,time
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v59'
PARENT=ROOT/'performance-v58'
PREV=parent.PREV

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))

def mutable(name,value):
    path=OUT/name;path.parent.mkdir(parents=True,exist_ok=True);temp=path.with_name(path.name+'.tmp-'+str(os.getpid()))
    for attempt in range(6):
        try:temp.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8');temp.replace(path);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))

def budget(estimate=0,large=False):
    from storage_v50 import physical
    old=parent.budget(0,large);total=0;seen=set()
    for p in list(OUT.rglob('*'))+list(ROOT.glob('*v59*')):
        if p.is_file():
            s=p.stat();key=s.st_dev,s.st_ino
            if key not in seen:seen.add(key);total+=physical(p)
    combined=old['combined_bound']+total+estimate+2_000_000
    assert combined<=14_950_000_000 and old['free_bytes']-estimate>=25_000_000_000
    if large:assert old['free_bytes']>=35_000_000_000
    return dict(parent_v58_bound=old['combined_bound'],v59_physical_bytes=total,combined_bound=combined,free_bytes=old['free_bytes'],estimate=estimate,budget_bytes=15_000_000_000,reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000)

def deadline_reached():return datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['deadline_UTC'])
def experiment_window_open():return datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])
def resumption_verified():return(OUT/'parent-resumption.json').exists()and read(OUT/'parent-resumption.json')['passed']

def require_work_window(label,estimated_seconds=60,native=False):
    session=read(OUT/'session.json');now=datetime.now(timezone.utc);close=datetime.fromisoformat(session['close_experiments_UTC']);deadline=datetime.fromisoformat(session['deadline_UTC']);latest=datetime.fromisoformat(session['latest_native_start_UTC'])
    allowed=session['status']=='ACTIVE'and now+timedelta(seconds=estimated_seconds)<close and(not native or now<latest)
    row=dict(time_UTC=now.isoformat(),label=label,estimated_seconds=estimated_seconds,native=native,allowed=allowed,seconds_until_research_close=(close-now).total_seconds(),seconds_until_deadline=(deadline-now).total_seconds())
    mutable('clock-last.json',row)
    with(OUT/'clock-log.jsonl').open('a',encoding='utf-8')as f:f.write(json.dumps(row)+'\n')
    print('V59 clock:',row['time_UTC'],'research remaining',int(row['seconds_until_research_close']),'s;',label,'allowed',allowed,flush=True)
    assert allowed,'Research window/budget closed; closure only, no new research or experiment'
    return row
