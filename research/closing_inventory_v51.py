from v51_common import *
import storage_v51 as storage
import storage_v50 as physical
import shutil,time

def main():
    assert not(OUT/'active-vm.lock').exists()
    current=storage.inventory('closing-before-seal')
    free=[];own=[]
    free_keys={'global_free_bytes','global_free_initial','global_free_final','v50_storage_free_bytes','global_SSD_free'}
    def collect(value,path):
        if isinstance(value,dict):
            for key,item in value.items():
                if type(item)is int and key in free_keys:free.append(dict(path=path,key=key,bytes=item))
                if type(item)is int and key=='v51_physical_bytes':own.append(item)
                collect(item,path)
        elif isinstance(value,list):
            for item in value:collect(item,path)
    for path in OUT.rglob('*.json'):
        if path.parts[len(OUT.parts)]in ['methods','content','sources','proof-cache','Street-payload-r1']:continue
        collect(read(path),str(path.relative_to(OUT)))
    compression=sum(read(OUT/name)['measured_data_bytes_reduced']for name in ['closed-evidence-compression-r1.json','closed-evidence-compression-r2.json'])
    cache=sum(physical.physical(p)for p in (ROOT/'__pycache__').glob('*')if p.is_file())
    scoped=list(OUT.rglob('*'))+[p for p in ROOT.glob('*v51*')if p.is_file()]
    seen=set();rounded=0
    for path in scoped:
        if not path.is_file():continue
        info=path.stat();key=(info.st_dev,info.st_ino)
        if key in seen:continue
        seen.add(key);size=physical.physical(path);rounded+=(size+4095)//4096*4096
    bound=rounded+compression+50_116_403+33_554_432+cache+50_000_000
    assert bound<9_950_000_000
    initial=read(OUT/'storage-initial.json');minimum=min(r['bytes']for r in free)
    result=dict(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        SSD_initial_free=initial['global_free_bytes'],SSD_closing_free=shutil.disk_usage(ROOT).free,
        minimum_observed_SSD_free=minimum,maximum_observed_global_SSD_used=current['global_total_bytes']-minimum,
        initial_own_data_bytes=initial['v51_physical_bytes'],closing_own_data_bytes=current['v51_physical_bytes'],
        net_scoped_growth=current['v51_physical_bytes']-initial['v51_physical_bytes'],
        maximum_sampled_own_bytes=max(own+[current['v51_physical_bytes']]),
        conservative_own_peak_upper_bound=bound,scope_cluster_rounding_upper=rounded,
        all_root_Python_cache_conservatively_added=cache,verified_temporary_extraction_bytes_added=50_116_403,
        cumulative_compression_reductions_added=compression,maximum_single_compression_temporary_added=33_554_432,
        bookkeeping_extra_margin=50_000_000,exact_continuous_peak_not_measured=True,
        budget_initial=5_000_000_000,budget_after_user_authorization=10_000_000_000,
        operational_reserve=25_000_000_000,freeze_large_at=35_000_000_000,
        other_projects_global_disk_changes_not_attributed_to_v51=True,
        all_observed_free_above_35GB=minimum>=35_000_000_000,
        largest=current['largest'],free_measurement_sources=free)
    emit('storage-closure-analysis.json',result)
    print(json.dumps({k:v for k,v in result.items()if k not in ['largest','free_measurement_sources']}),flush=True)

if __name__=='__main__':main()
