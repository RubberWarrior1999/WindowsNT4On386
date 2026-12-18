"""Contract-aware v43 Windows analysis; raw snapshots are never overwritten."""
from v43_common import *
from inspect_installed_boot import FAT16
from collections import Counter,defaultdict
import statistics as stats

KINDS={1:'CMPXCHG',2:'XADD',3:'BSWAP',4:'CMPXCHG8B',5:'INVLPG',6:'CPUID',7:'RDTSC',99:'UNKNOWN_UD_OPCODE'}
CASES=['ExchangeAdd API -> native LOCK ADD','identical ExchangeAdd API control','admitted original CAS gateway -> existing CAS bridge','forced original exchange tail -> native XCHG','existing Exchange helper -> native XCHG','register preparation -> immediate ADD','empty control -> native ADD','Increment API consumer -> native ADD window','Decrement API consumer -> native DEC window']
PHASES={0:'UNTAGGED_PROCESS_OR_BOOT',1:'STARTUP_WAIT',2:'FILES',3:'GRAPHICS',4:'WIN32_MODAL',5:'NTVDM_TEXT',20:'DIAGNOSTIC_SETUP',30:'INTERLOCKED_CONCURRENCY',50:'VB5_RUNTIME',60:'VB6_RUNTIME',70:'VB5_NHLOADER_LAUNCH',80:'EXPLORER_LAUNCH',90:'DONE'}

def measurements(r):
    s=r['V43'];freq=s[8]+(s[9]<<32);assert freq>0 and s[10]==144
    hz=r['effective_cpu_model']['hz'];rows=[]
    for c in range(9):
        groups=[[],[]];blocks=[]
        for b in range(16):
            x=s[256+(c*16+b)*8:264+(c*16+b)*8];case,v,block,n,lo,hi,word,checksum=x
            assert (case,block,v,n)==(c,b,(b^(b>>1))&1,1024)
            expected=1 if c in [3,4] else ((-n)&0xffffffff) if c==8 else 0 if c==6 and v==0 else n
            assert word==expected
            if c in [3,4]:assert checksum==n-1
            if c==2:assert checksum==n*(n-1)//2
            ticks=(lo+(hi<<32))/n;groups[v].append(ticks);blocks.append(dict(block=b,variant=v,ticks_per_operation=ticks,checksum=checksum,final_word=word))
        old,new=map(stats.median,groups);deltas=[]
        for q in range(0,16,4):
            four=blocks[q:q+4];deltas.append(stats.mean(x['ticks_per_operation'] for x in four if x['variant']==0)-stats.mean(x['ticks_per_operation'] for x in four if x['variant']==1))
        separation='FASTER' if min(groups[0])>max(groups[1]) else 'SLOWER' if max(groups[0])<min(groups[1]) else 'OVERLAPPING'
        rows.append(dict(case=c,label=CASES[c],old_ticks_per_operation=groups[0],new_ticks_per_operation=groups[1],old_cycles=old*hz/freq,new_cycles=new*hz/freq,cycles_saved=(old-new)*hz/freq,
                         old_us=old*1e6/freq,new_us=new*1e6/freq,ABBA_group_saved_cycles=[d*hz/freq for d in deltas],separation=separation,identical_control=c==1,
                         scope='complete Ring3 C call, argument/register preparation, operation, return, common loop and amortized QPC; not exclusive handler cycles',blocks=blocks))
    return dict(QPC_frequency=freq,qualified_CPU_hz=hz,records=144,rows=rows,raw_shared_words_sha256=hashlib.sha256(struct.pack('<4096I',*s)).hexdigest())

def inventory(folder,r):
    snapshots=[read(p) for p in sorted((folder/'reports/run').glob('checkpoint-*.json'))]+[r]
    modules={};kernel={};unknown=[]
    fs=FAT16(folder/'vm/disk-cas-lab.img');images={};byname=defaultdict(list)
    try:
        for path in fs.files:byname[path.rsplit('/',1)[-1].lower()].append(path)
        for snap in snapshots:
            unknown.extend(snap.get('module_states_unknown',[]))
            for m in snap.get('all_process_modules',[]):modules[(m['CR3'],m['module'],m['base'],m['SizeOfImage'],m['path'])]=m
            for m in snap.get('loaded_kernel_modules',[]):kernel[(m['module'],m['base'])]=m
        names={m['module'] for m in list(modules.values())+list(kernel.values())}
        for name in names:
            paths=byname[name]
            if len(paths)!=1:continue
            raw=fs.content(paths[0])
            try:p=pefile.PE(data=raw,fast_load=True)
            except pefile.PEFormatError:continue
            images[name]=dict(path=paths[0],sha256=hashlib.sha256(raw).hexdigest(),SizeOfImage=p.OPTIONAL_HEADER.SizeOfImage)
    finally:fs.close()
    for m in kernel.values():
        if m['module'] in images:m.update(SizeOfImage=images[m['module']]['SizeOfImage'])
    return list(modules.values()),list(kernel.values()),images,unknown,snapshots

def phase_name(n):return 'DIAGNOSTIC_BENCHMARK_'+str(n-100) if 100<=n<=108 else PHASES.get(n,'UNRECOGNIZED_PHASE_'+str(n))

def profile(folder,r):
    user,kernel,images,unknown,snapshots=inventory(folder,r);out=[]
    for group in r['profiler43_live']['groups']:
        for row in group['rows']:
            x=dict(row);pc=x['pc'];cr3=x['cr3'];pool=kernel if x['cpl']==0 else user
            exact=[m for m in pool if 'SizeOfImage' in m and m['base']<=pc<m['base']+m['SizeOfImage'] and (x['cpl']==0 or m['CR3']==cr3)]
            unique={(m['module'],m['base']) for m in exact};status='SNAPSHOT_PROCESS_RANGE_BOUND' if x['cpl']==3 else 'SNAPSHOT_KERNEL_RANGE_BOUND'
            if len(unique)!=1:
                unique={(m['module'],m['base']) for m in pool if 'SizeOfImage' in m and m['base']<=pc<m['base']+m['SizeOfImage']};status='IMAGE_RANGE_ONLY_PROCESS_MAPPING_UNPROVEN'
            if len(unique)==1:
                name,base=next(iter(unique));x.update(module=name,rva=pc-base,rva_hex=hex(pc-base),source_image=images.get(name),mapping_status=status)
            else:x.update(module='UNKNOWN',rva=None,mapping_status='UNRESOLVED_OR_AMBIGUOUS_IMAGE')
            x.update(engine=group['engine'],instruction=KINDS.get(x['kind'],'UNKNOWN'),phase_name=phase_name(x['phase']),benchmark_diagnostic=100<=x['phase']<=108,
                     actual_UD_vector_requests=x['UD'],inclusive_return_us=x['inclusive_return_ticks']*1e6/r['effective_cpu_model']['hz'],cost_contract='same CR3+FS CPL3 resume span; inclusive, may overlap other threads and scheduling; no exclusive CPU sum',full_instruction_bytes_attested=False,
                     externally_visible_memory_observers_closed=False,thread_generation_reuse_certified=False)
            x['CS_selector_low_bits']=x['cpl']
            x['privilege_record_limit']='CS & 3 recorded without VM/PE; not a valid CPL classification for real/V86 code'
            x['compatibility_class']='VDM_BOP_BYTE_PATTERN_NOT_A_386_OPTIMIZATION' if x['bytes'].startswith('c4c4') else 'RECOGNIZED_OPCODE_FAMILY' if x['kind']!=99 else 'UNKNOWN_UD_NOT_ASSIGNED_TO_INCOMPATIBLE_FAMILY'
            x['eligible_incompatibility_profile']=x['kind']!=99
            out.append(x)
    aggregate={}
    for x in out:
        key=(x['module'],x['rva'],x['instruction'],x['cpl'],x['benchmark_diagnostic'],x['phase_name'])
        if key not in aggregate:aggregate[key]={k:x[k] for k in ['module','rva','rva_hex','instruction','cpl','benchmark_diagnostic','phase_name','compatibility_class','eligible_incompatibility_profile'] if k in x}|dict(attempts=0,UD=0,user_returns=0,inclusive_return_ticks=0,opcode_debit=0,contexts=0,pending=0)
        a=aggregate[key]
        for key2 in ['attempts','UD','user_returns','inclusive_return_ticks','opcode_debit','pending']:a[key2]+=x[key2]
        a['contexts']+=1
    probe_rows=[];spec=read(folder/'atomic-targets.json');live=r.get('targets43_live')
    if live:
        for g in live['tables']:
            for x in g['rows']:
                meta=spec[x['id']];assert x['pc']==meta['pc'] and x['expected']==meta['expected']
                probe_rows.append(dict(meta,**{k:v for k,v in x.items() if k not in meta},metric=live['metric'],engine_output=g['path']))
    static=[]
    for item in read(OUT/'static-sites-r3.json')['rows']:
        name,at=item['module'],item['rva'];matches=[x for x in out if x['module']==name and x['rva']==at]
        static.append(dict(module=name,rva=at,rva_hex=hex(at),static_class=item['evidence'],old_classifier=item['status'],observed_attempts=sum(x['attempts'] for x in matches),actual_UD=sum(x['UD'] for x in matches),non_benchmark_UD=sum(x['UD'] for x in matches if not x['benchmark_diagnostic']),
                           loaded_image_observed=name in images,zero_observations_is_not_unreachability=True,match_requires_canonical_instruction_address=True))
    explorer=[dict(checkpoint=p.name,processes=[x['name'] for x in read(p).get('processes',[])]) for p in sorted((folder/'reports/run').glob('checkpoint-*.json')) if any(x['name'].lower()=='explorer.exe' for x in read(p).get('processes',[]))]
    return dict(rows=out,by_site_and_phase=sorted(aggregate.values(),key=lambda x:x['UD'],reverse=True),static_catalog_observations=static,target_counters=probe_rows,
                passive_coverage=[{k:g[k] for k in ['engine','dispatches','overflow','unreadable','transient_rows_unknown']} for g in r['profiler43_live']['groups']],modules=user,kernel_modules=kernel,images=images,module_inventory_unknown=unknown,explorer_checkpoints=explorer,
                phase0_is_not_a_boot_only_interval=True,no_global_boot_cost_claim=True)

def analyze(folder):
    r=read(folder/'windows-result.json');s=r.get('V43',[])
    checks=dict(CPU=r.get('CPU_qualified',False),paused=r.get('snapshot_paused_owned_emulator',False),invisible=r.get('private_desktop_never_activated',False) and r.get('invisible',False),no_bugcheck=bool(r.get('bugcheck')) and all(int(x,16)==0 for x in r['bugcheck']),
                workload=r.get('expanded_workload',{}).get('marker')=='0x34e0d00d',child=len(s)==4096 and s[2]==0x43b0d00d and s[5]==0,concurrency=len(s)>32 and 0<=s[30]<4 and s[31]==8192 and s[32]==0,VB5=len(s)>50 and s[42]==256,VB6=len(s)>50 and s[50]==256)
    if not all(checks.values()):return dict(case=folder.name,status='INSTRUMENTAL_OR_WORKLOAD_FAILURE_NOT_SUCCESS',checks=checks,child_words=s[:90],no_automatic_Windows_fault_attribution=True)
    return dict(case=folder.name,CPU=r['CPU_requested'],status='QUALIFIED_NEW_EXPERIMENT',checks=checks,source_result_sha256=sha(folder/'windows-result.json'),observer_sha256=r['observer_sha256'],effective_CPU=r['effective_cpu_model'],
                child_words=s[:90],workload=r['expanded_workload'],NTFS_bytes=r['expanded_workload']['bytes_written_and_reread'],PIT=measurements(r),profile=profile(folder,r),
                limitations=['short bounded workload, not long stability or normal interactive logon certification','VB5/6 runtimes called from native harness; NHLOADER is a separately launched existing VB5 application, timeout termination is not a functional pass','no general user #UD admission added','no RAS kernel integration','no promoted replacement'])

def main():
    folders=[p for p in sorted((OUT/'windows').iterdir()) if (p/'windows-result.json').exists()];results=[analyze(p) for p in folders]
    good=[r for r in results if r['status']=='QUALIFIED_NEW_EXPERIMENT']
    print('Qualified',[(r['case'],sum(x['UD'] for x in r['profile']['rows']),len(r['profile']['target_counters']))for r in good],flush=True)
    for r in good:
        print(r['case'],'PIT savings',[(x['case'],round(x['cycles_saved'],2),x['separation'])for x in r['PIT']['rows']],flush=True)
    if '--publish' in sys.argv:emit('Windows-analysis.json',dict(results=results,qualified=len(good),new_measurements=True,zero_new_binary_optimizations_integrated=True))

if __name__=='__main__':main()
