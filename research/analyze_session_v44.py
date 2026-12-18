"""Keep real-logon observations separate from directed atomic microbenchmarks."""
from v44_common import *
from collections import defaultdict

def main():
    summary=read(OUT/'normal-session-r4-results.json');rows=[]
    for boot in summary['boots']:
        file=Path(boot['path']);r=read(file);j=boot['journal'];names={p['name'].lower()for p in r.get('processes',[])}
        maps=[]
        for p in file.parent.glob('checkpoint-*.json'):maps.extend(read(p).get('all_process_modules',[]))
        maps.extend(r.get('all_process_modules',[]));events=[];kbase=pe((OUT/'sources/kernel32.dll').read_bytes()).OPTIONAL_HEADER.ImageBase;counts={at:0 for at in [0x511a,0x512e,0x5169]}
        for g in r['profiler43_live']['groups']:
            for e in g['rows']:
                pool={(m['module'],m['base'],m['process'])for m in maps if e['cr3']==m['CR3']and e['EPROCESS']==m['eprocess']and m['base']<=e['pc']<m['base']+m['SizeOfImage']}
                if len(pool)==1:
                    name,base,process=next(iter(pool));mapped=dict(module=name,rva=e['pc']-base,process=process)
                else:mapped=dict(module='UNKNOWN',process='UNKNOWN',rva=None)
                events.append(dict(e,**mapped,retirement_not_implied_by_attempt=True,whole_interval_module_lifetime_closed=False))
                if e['PE']==1 and e['VM']==0 and e['cpl']==3 and e['pc']-kbase in counts:counts[e['pc']-kbase]+=e['UD']
        valid=boot['boot']==2 and len(j)==256 and j[0]==0x44de5001 and j[1]==0x44de5ddd and j[3]==1 and j[4]==1 and j[8]==5 and j[13]==1000 and j[20]!=0x3e7 and j[22]==1 and j[31]>=300000 and j[44]==256 and j[45]==256 and j[46]==0
        rows.append(dict(boot=boot['boot'],snapshot_sha256=sha(file),actual_CPU=r['effective_cpu_model'],bounded_desktop_probe_passed=valid,Explorer_observed='explorer.exe'in names,guest_probe_ms=j[31]if len(j)>31 else None,paint_count=j[40]if len(j)>40 else None,NTFS_verified_operations=j[43]if len(j)>43 else None,VB5_conversion_count=j[44]if len(j)>44 else None,VB6_conversion_count=j[45]if len(j)>45 else None,events=events,KERNEL32_UD={hex(k):n for k,n in counts.items()},no_directed_Interlocked_benchmark_in_this_cohort=True,workloads='normal logon, parent bounded GDI/NTFS/NTVDM and standard-user desktop probe; not uncontrolled everyday usage',full_VB_applications_certified=False,clean_shutdown_certified=False,image_hashes_persist=boot['image_hashes_persist']))
    assert len(rows)==2 and rows[1]['bounded_desktop_probe_passed']and rows[1]['Explorer_observed']
    emit('normal-session-analysis.json',dict(rows=rows,normal_logon_probe_passed=True,prolonged_stability_certified=False,full_functional_certification=False,production_changes_promoted=0))
    print('Bounded real-logon probe verified',rows[1]['guest_probe_ms'],'ms;',rows[1]['NTFS_verified_operations'],'NTFS checks',flush=True)

if __name__=='__main__':main()
