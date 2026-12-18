"""One V53 working set; joint conservative growth charge stays below 15 GB."""
from v53_common import *
from storage_v50 import physical
import shutil,time
def current():
    paths=[p for p in OUT.rglob('*')if p.is_file()]+[p for p in ROOT.glob('*v53*')if p.is_file()]
    seen=set();rows=[];total=0
    for p in paths:
        stat=p.stat();key=(stat.st_dev,stat.st_ino);size=physical(p)
        rows.append(dict(path=str(p.relative_to(ROOT)),logical=stat.st_size,physical=size))
        if key not in seen:seen.add(key);total+=size
    return total,rows
def preflight(estimate,large=False):
    free=shutil.disk_usage(ROOT).free;used,_=current()
    prior=read(PREV/'storage-closure-analysis.json')['combined_conservative_growth_bound']
    assert free-estimate>=25_000_000_000,'Only low-storage work at/below the shared reserve'
    assert not large or free>=35_000_000_000,'New images and large captures suspended'
    assert prior+used+estimate<=14_950_000_000,'15 GB growth budget, with metadata margin'
    return dict(global_free_bytes=free,v53_physical_bytes=used,estimated_growth=estimate,
      prior_v51_v52_conservative_bound_charged=prior,budget_bytes=15_000_000_000,
      reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000)
def inventory(tag):
    value=preflight(0);_,rows=current()
    value.update(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
      largest=sorted(rows,key=lambda r:r['physical'],reverse=True)[:15],one_owned_NT4_VM_at_a_time=True)
    emit('storage-'+tag+'.json',value);print(json.dumps(value),flush=True)
if __name__=='__main__':inventory(sys.argv[1]if len(sys.argv)>1 else'initial')
