"""Shared operational reserve: 25 GB. V51 incremental peak budget: 10 GB."""
from v51_common import *
import shutil
import storage_v50 as base

def physical_total():
    total=0;seen=set()
    paths=list(OUT.rglob('*'))+[p for p in ROOT.glob('*v51*')if p.is_file()]
    for path in paths:
        if not path.is_file():continue
        stat=path.stat();key=(stat.st_dev,stat.st_ino)
        if key in seen:continue
        seen.add(key);total+=base.physical(path)
    return total

def preflight(estimated_growth,large=False):
    disk=shutil.disk_usage(ROOT);used=physical_total()
    assert disk.free>=25_000_000_000,'Only low-storage analysis at/below shared operational reserve'
    assert not large or disk.free>=35_000_000_000,'New images and extensive captures suspended'
    assert used+estimated_growth<=9_950_000_000,'10 GB peak budget, with 50 MB bookkeeping margin'
    assert disk.free-estimated_growth>=25_000_000_000,'Shared 25 GB reserve must remain available'
    return dict(global_free_bytes=disk.free,v51_physical_bytes=used,estimated_growth=estimated_growth,
                reserve_bytes=25_000_000_000,peak_budget_bytes=10_000_000_000)

def inventory(label):
    disk=shutil.disk_usage(ROOT);rows=[];seen=set();total=0
    for path in list(OUT.rglob('*'))+[p for p in ROOT.glob('*v51*')if p.is_file()]:
        if not path.is_file():continue
        info=path.stat();key=(info.st_dev,info.st_ino);physical=base.physical(path)
        rows.append(dict(path=str(path.relative_to(ROOT)),logical=info.st_size,physical=physical))
        if key not in seen:seen.add(key);total+=physical
    result=dict(global_free_bytes=disk.free,global_total_bytes=disk.total,
        v51_physical_bytes=total,hardlinks_counted_once=True,
        reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000,
        low_storage_only_at_bytes=25_000_000_000,peak_budget_bytes=10_000_000_000,
        root_v51_sources_included=True,largest=sorted(rows,key=lambda r:r['physical'],reverse=True)[:20])
    emit('storage-'+label+'.json',result);print(json.dumps(result),flush=True);return result

def sparse_clone(source,destination):
    old=base.OUT
    try:base.OUT=OUT;return base.sparse_clone(source,destination)
    finally:base.OUT=old

lower_own_priority=base.lower_own_priority
sparse_estimate=base.sparse_estimate

if __name__=='__main__':
    lower_own_priority();inventory(sys.argv[1]if len(sys.argv)>1 else'initial')
