"""New evidence only. R53's sealed data and accepted tests are reused unchanged."""
from v53_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib
import sys
sys.dont_write_bytecode=True
OUT=ROOT/'performance-v54'
PREV=ROOT/'performance-v52'  # Retained runner compatibility; not the evidence parent.
WORK=ROOT/'performance-v53/DDRAW-debug386-r1/vm'
LOCK=ROOT/'performance-v53/active-vm.lock'

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))

def budget(estimate=0,large=False):
    from storage_v53 import current as parent_usage
    from storage_v50 import physical
    import shutil
    previous,_=parent_usage();total=0;seen=set()
    for p in list(OUT.rglob('*'))+list(ROOT.glob('*v54*')):
        if not p.is_file():continue
        info=p.stat();key=(info.st_dev,info.st_ino)
        if key not in seen:seen.add(key);total+=physical(p)
    inherited=read(ROOT/'performance-v52/storage-closure-analysis.json')['combined_conservative_growth_bound']
    free=shutil.disk_usage(ROOT).free
    assert free-estimate>=25_000_000_000
    assert not large or free>=35_000_000_000
    assert inherited+previous+total+estimate<=14_950_000_000
    return dict(free_bytes=free,inherited_bound=inherited,v53_physical_bytes=previous,
        v54_physical_bytes=total,estimate=estimate,budget_bytes=15_000_000_000,
        combined_bound=inherited+previous+total+estimate)
