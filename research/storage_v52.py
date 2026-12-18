"""Conservative joint v51+v52 growth ceiling, including known old peak margin."""
from v52_common import *
import storage_v50 as physical
import shutil,time

def current():
    paths=[p for p in OUT.rglob('*')if p.is_file()]+[p for p in ROOT.glob('*v52*')if p.is_file()]
    seen=set();rows=[];total=0
    for p in paths:
        info=p.stat();key=(info.st_dev,info.st_ino);size=physical.physical(p)
        rows.append(dict(path=str(p.relative_to(ROOT)),logical=info.st_size,physical=size))
        if key not in seen:seen.add(key);total+=size
    return total,rows

def preflight(estimate,large=False):
    free=shutil.disk_usage(ROOT).free;used,_=current()
    prior=read(PREV/'storage-closure-analysis.json')['conservative_own_peak_upper_bound']
    assert free-estimate>=25_000_000_000
    assert not large or free>=35_000_000_000
    assert prior+used+estimate<=9_950_000_000
    return dict(global_free_bytes=free,v52_physical_bytes=used,estimated_growth=estimate,
        prior_v51_conservative_peak_charged=prior,combined_growth_budget_bytes=10_000_000_000,
        operational_reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000)

def inventory(tag):
    total,rows=current();value=preflight(0)
    value.update(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),v52_physical_bytes=total,
        largest=sorted(rows,key=lambda r:r['physical'],reverse=True)[:15],one_owned_Windows_VM_at_a_time=True)
    emit('storage-'+tag+'.json',value);print(json.dumps(value),flush=True)

if __name__=='__main__':inventory(sys.argv[1]if len(sys.argv)>1 else'initial')
