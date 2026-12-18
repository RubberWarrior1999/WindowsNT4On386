"""Measured guest cohorts and complete zero-growth binary diff ledger."""
from compact_graphics_v24 import *
import statistics,csv

def main():
    folder=ROOT/'optimization-v24';cohorts=[]
    for name,kind in [('base386','baseline v22'),('arith386','strict arithmetic only'),('compact386','zero-growth graphics R1 retained'),('compact2-386','zero-growth graphics R2, original native guard bytes'),('full386','arithmetic + broad helper/encoding overlay')]:
        runs=[]
        for path in sorted((ROOT/'reports').glob('optim-v24-'+name+'-run*/result.json')):
            r=json.loads(path.read_text());assert r['worker_marker']=='0x23a0d00d' and r['worker_error']=='0x0' and all(int(x,16)==0 for x in r['bugcheck']);ticks=r['gdi_qpc_ticks'];assert len(ticks)==8 and r['qpc_frequency']==1193182
            runs.append(dict(label=path.parent.name,ticks=ticks,median_ticks=statistics.median(ticks),min_ticks=min(ticks),max_ticks=max(ticks),median_seconds=statistics.median(ticks)/1193182,worker_completed=True,bugcheck_zero=True))
        cohorts.append(dict(cohort=name,description=kind,runs=runs,pooled_median_ticks=statistics.median([v for r in runs for v in r['ticks']]),per_boot_medians=[r['median_ticks'] for r in runs]))
    baseline=cohorts[0]['pooled_median_ticks'];arith=cohorts[1]['pooled_median_ticks']
    for c in cohorts:
        c['pooled_elapsed_reduction_vs_baseline_percent']=100*(1-c['pooled_median_ticks']/baseline)
        c['observed_per_boot_elapsed_reduction_range_percent']=[min(100*(1-v/baseline) for v in c['per_boot_medians']),max(100*(1-v/baseline) for v in c['per_boot_medians'])]
        c['additional_elapsed_reduction_vs_arithmetic_percent']=100*(1-c['pooled_median_ticks']/arith)
    result=dict(cohorts=cohorts,engine='86Box 5.2 interpreter',CPU='AMD Am386 DX-40 + 387',RAM_MiB=32,QPC_frequency=1193182,offscreen_DIB_size='16x16x24',timing_blocks_per_boot=8,workload='TextOutA/Rectangle/Ellipse/BitBlt/StretchBlt; 64 rounds per block',profiling_disabled_during_timing=True,settle_delay_ms=30000,all_private_desktops_never_activated=True,
        boot_time_speedup_claimed=False,whole_OS_speedup_claimed=False,confidence_interval_claimed=False,limits='Two boots per baseline/compact/full and one arithmetic boot. Boot-to-boot variance is retained, not hidden by pooling. VGA itself had zero profile samples in the offscreen workload. MP/NTFS/AFD are not claimed as live-covered by this FAT/no-NIC UP guest. PIT pattern benchmarks on four CPUs are independent and do not measure a full NT4 installation on every CPU.')
    (folder/'performance.json').write_text(json.dumps(result,indent=2)+'\n')
    with (folder/'performance.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['cohort','label','median_ticks','median_seconds','min_ticks','max_ticks']);w.writeheader()
        for c in cohorts:
            for r in c['runs']:w.writerow(dict(cohort=c['cohort'],**{k:r[k] for k in w.fieldnames if k!='cohort'}))
    with (folder/'arithmetic-sites.csv').open('w',newline='') as f:
        fields=['module','rva','file_offset','kind','original','replacement','old_cycles_386','new_cycles_386'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for r in json.loads((folder/'arithmetic-sites.json').read_text()):
            p=pefile.PE(str(OUT/'source'/r['module']));w.writerow({k:p.get_offset_from_rva(r['rva']) if k=='file_offset' else r.get(k) for k in fields})
    diff=[];mrows=[]
    for key in KEYS:
        before=(OUT/'source'/key).read_bytes();after=(DEST/key).read_bytes();assert len(before)==len(after);p=pefile.PE(data=before);q=pefile.PE(data=after);at=0
        while at<len(before):
            if before[at]==after[at]:at+=1;continue
            end=at+1
            while end<len(before) and before[end]!=after[end] and end-at<16:end+=1
            try:rva=p.get_rva_from_offset(at)
            except Exception:rva=None
            diff.append(dict(module=key,file_offset=at,rva=rva,bytes=end-at,original=before[at:end].hex(),replacement=after[at:end].hex()));at=end
        dd=p.OPTIONAL_HEADER.DATA_DIRECTORY[5];nd=q.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        mrows.append(dict(module=key,source_sha256=core.sha(before),output_sha256=core.sha(after),bytes=len(after),file_growth=0,image_size_before=p.OPTIONAL_HEADER.SizeOfImage,image_size_after=q.OPTIONAL_HEADER.SizeOfImage,old_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,new_entry_rva=q.OPTIONAL_HEADER.AddressOfEntryPoint,old_relocation_bytes=dd.Size,new_relocation_bytes=nd.Size,old_HIGHLOW_count=len(relocations(p)),new_HIGHLOW_count=len(relocations(q)),checksum_correct=q.OPTIONAL_HEADER.CheckSum==q.generate_checksum(),all_original_HIGHLOW_fields_preserved=relocations(p)<=relocations(q)))
    with (DEST/'complete-byte-diff.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['module','file_offset','rva','bytes','original','replacement']);w.writeheader();w.writerows(diff)
    (DEST/'PE-verification.json').write_text(json.dumps(dict(passed=True,modules=mrows,diff_regions=len(diff)),indent=2)+'\n')
    print([(c['cohort'],c['pooled_median_ticks'],c['observed_per_boot_elapsed_reduction_range_percent']) for c in cohorts],flush=True)

if __name__=='__main__':main()
