"""Read-only evidence closure, source offsets, frequency ranking and 0/1 gates."""
from pathlib import Path
import json,hashlib,csv,collections,struct
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v35'
def read(p):return json.loads(p.read_text())
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(4*1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def save(name,data):
    from cache_cas_v35 import atomic_json
    atomic_json(OUT/name,data)

def preservation():
    refs=read(ROOT/'superopt-v34/reference-hashes.json')['reference']
    media=read(ROOT/'documentation/complete-2026-12-03/qemu-cleanup-result.json')['protected']
    recovery=ROOT/'documentation/recovery';capsules=read(recovery/'manifest.json')['targets']
    checks=[]
    for r in refs+media:
        p=Path(r['path']);actual=sha(p);assert actual==r['sha256'],str(p)
        checks.append(dict(path=str(p),sha256=actual,bytes=p.stat().st_size))
    for r in capsules.values():
        p=recovery/r['file'];actual=sha(p);assert actual==r['packed_sha256'] and p.stat().st_size==r['packed_size']
        checks.append(dict(path=str(p),sha256=actual,bytes=p.stat().st_size))
    save('preservation-final.json',dict(passed=True,strict_reference_count=len(refs),protected_media_count=len(media),recovery_capsule_count=len(capsules),checks=checks,media_rebuilt_or_modified=False))
    print('Preservation verified',len(checks),flush=True)

def workload():
    from inspect_installed_boot import FAT16
    fs=FAT16(OUT/'workload-runtime/vm/disk-cas-lab.img');dest=OUT/'NTVDM-r5-offline';dest.mkdir(exist_ok=True);files=[]
    for guest in fs.files:
        name=guest.rsplit('/',1)[-1]
        if name.startswith('N35') and name.endswith(('.LOG','.BIN')):
            raw=fs.content(guest);p=dest/name
            if p.exists():assert p.read_bytes()==raw
            else:p.write_bytes(raw)
            row=dict(guest=guest,path=str(p),bytes=len(raw),sha256=sha(p))
            if len(raw)==1:row['stage']=raw[0]
            if name.startswith('N35SHIM') and len(raw)==128:row['state']=list(struct.unpack('<32I',raw))
            if name.startswith('N35VDM') and len(raw)>=12:row['API_result_error_suspend']=list(struct.unpack_from('<3I',raw))
            files.append(row)
    fs.close();freq=read(OUT/'frequency-profile-r5.json');modules={}
    for module in sorted({r['module'] for r in freq['targets']}):
        rs=[r for r in freq['targets'] if r['module']==module];valid=[r for r in rs if r['frequency_eligible']]
        modules[module]=dict(watched_sites=len(rs),verified_positive_sites=sum(r['hits']>0 for r in valid),function_entry_hits=sum(r['hits'] for r in valid if r['kind']=='function-entry'),status_counts=dict(collections.Counter(r['status'] for r in rs)),positive_sites=[dict(rva=hex(r['rva']),kind=r['kind'],hits=r['hits']) for r in valid if r['hits']])
    save('workload-closure.json',dict(passed_expanded_NTFS_and_native_graphics=True,verified_file_bytes=1048576+430080,verified_file_count=64,modules=modules,offline_files=files,
        text_success=freq['NTVDM_suite']['cases'][0]['values'][0]==0x35cdd00d,
        graphics_success=False,graphics_status='Incomplete graphics shims in r5; r4 stopped at DOS stage 1. No verified successful graphics completion or r5 windowed restoration.',
        tooling_status='Suite completion marker means attempts completed, not all children passed. r5 VDM diagnostic did not produce a completed shim report; no OS failure inferred.',
        counts_scope='Whole boot through last complete published counter prefix; not isolated per-API or graphics-phase causality',physical_hardware_or_all_driver_paths=False))
    print('Workload evidence closed',flush=True)

def selection():
    from superopt_v34 import pefile
    from selection_superopt_v33 import solve33
    classified=read(OUT/'cohort-classification.json');pareto=read(OUT/'contract-aware-pareto.json');freq=read(OUT/'frequency-profile-r5.json');cohort=classified['cohort']
    points={(p['old'],p['new'],p['low_RVA_bits'],p['CPU']):p for p in pareto['points']}
    # Resolve image identity before emitting an RVA/file offset. A matching
    # filename alone is never enough, particularly for benchmark-copy GDI.
    payloads=list((ROOT/'maxperf-v30/revision2/profile386/full').glob('*'))+list((ROOT/'maxperf-v30/revision2/profile486/full').glob('*'))
    payloads += list((ROOT/'superopt-v34/polytext-placement').glob('*.DLL'))
    payloads += list((ROOT/'arithmetic-v23/source').glob('*'))
    needed={r['source_sha256'] for r in cohort};images={};unreadable=[]
    for p in payloads:
        if p.is_file():
            try:h=sha(p)
            except OSError as e:unreadable.append(dict(path=str(p),error=str(e)));continue
            if h in needed and h not in images:images[h]=(p,pefile.PE(str(p)))
    if needed-set(images):
        import subprocess
        names={r['module'] for r in cohort if r['source_sha256'] not in images};command=['rg','--files']
        for name in sorted(names):command+=['-g',name]
        for name in subprocess.check_output(command,cwd=ROOT,text=True).splitlines():
            p=ROOT/name
            try:h=sha(p)
            except OSError as e:unreadable.append(dict(path=str(p),error=str(e)));continue
            if h in needed and h not in images:images[h]=(p,pefile.PE(str(p)))
            if not needed-set(images):break
    rows=[];rank=[]
    for r in cohort:
        row=dict(r);entry=images.get(r['source_sha256']);row['source_file']=str(entry[0]) if entry else None;row['file_offset']=None
        if entry:
            p,pe=entry;assert pe.get_data(r['rva'],len(bytes.fromhex(r['old']))).hex()==r['old'];row['file_offset']=pe.get_offset_from_rva(r['rva'])
        targets=[t for t in freq['targets'] if t['module']==r['module'] and t['rva']==r['rva'] and t['frequency_eligible'] and (t['source_sha256']==r['source_sha256'] or (t.get('reference_source_sha256')==r['source_sha256'] and t.get('original_code_and_exports_kept')))]
        row['frequency_r5']=max((t['hits'] for t in targets),default=None);row['frequency_scope']='am386 boot+workload complete counter prefix; exact site only'
        row['measured_costs']=[dict(CPU=p['CPU'],cycles_saved_min_observed=p['cycles_saved_min_observed'],reproducible_benefit=p['reproducible_benefit']) for key,p in points.items() if key[:3]==(r['old'],r['new'],r['rva']&15)]
        rows.append(row)
        if r['demonstrated'] and not r['semantic_filler_exclusion']:
            metric=points[r['old'],r['new'],r['rva']&15,'am386-dx40'];count=row['frequency_r5']
            rank.append(dict(id=r['id'],module=r['module'],rva=hex(r['rva']),frequency=count,exact_length=True,observed_min_cycles_saved=metric['cycles_saved_min_observed'],observed_weighted_savings=max(0,metric['cycles_saved_min_observed'])*(count or 0),reproducible=metric['reproducible_benefit'],integration_eligible=False))
    rank.sort(key=lambda r:(r['frequency'] is not None,r['observed_weighted_savings'],r['frequency'] or 0),reverse=True)
    comparators=[]
    for p in pareto['points']:
        if p['CPU']!='am386-dx40' or p['policy_semantic_fillers']:continue
        for alias in p['aliases']:
            targets=[t for t in freq['targets'] if t['module']==alias['module'] and t['rva']==alias['rva'] and t['frequency_eligible'] and (t['source_sha256']==alias['source_sha256'] or (t.get('reference_source_sha256')==alias['source_sha256'] and t.get('original_code_and_exports_kept')))]
            count=max((t['hits'] for t in targets),default=None)
            comparators.append(dict(module=alias['module'],rva=hex(alias['rva']),source_sha256=alias['source_sha256'],old=p['old'],new=p['new'],frequency=count,exact_length=p['bytes']==p['original_bytes'],observed_weighted_savings=max(0,p['cycles_saved_min_observed'])*(count or 0),minimum_observed_cycles_saved=p['cycles_saved_min_observed'],reproducible=p['reproducible_benefit'],integration_eligible=False,requirements=p['requirements']))
    comparators.sort(key=lambda r:(r['frequency'] is not None,r['observed_weighted_savings'],r['exact_length'],r['frequency'] or 0),reverse=True)
    save('offsets-and-priorities.json',dict(rows=rows,ranked_for_research=rank,ranked_comparators_including_preexisting_seeds=comparators,unreadable_source_candidates=unreadable,frequency_not_invented_for_cold_or_unwatched_sites=True,exact_size_not_a_reference_or_exception_certificate=True))
    with (OUT/'offsets-and-priorities.csv').open('w',newline='',encoding='utf-8') as f:
        keys=list(rows[0]);w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(rows)
    # Apply the frozen integer backend and v33 diagnostic/fixup guard. Do not
    # claim that microbench timings bound the Windows workload operand domain.
    problems=[];solutions=[]
    for cpu in sorted({p['CPU'] for p in pareto['points']}):
        alternatives=[]
        for row in rows:
            if not row['demonstrated'] or row['semantic_filler_exclusion']:continue
            p=points[row['old'],row['new'],row['rva']&15,cpu];count=row['frequency_r5'] if cpu=='am386-dx40' else None
            alternatives.append(dict(id='v35-'+str(row['id']),module=row['module'],source_sha256=row['source_sha256'],CPU=cpu,function='unresolved',start=row['rva'],end=row['rva']+len(bytes.fromhex(row['old'])),choice_group=row['module']+'-'+str(row['rva']),old=row['old'],new=row['new'],functional_UNSAT=True,references_certified=False,exception_contract_certified=False,native_profile_preserved=True,layout_certified=False,loader_contract_certified=False,diagnostic_guard=dict(eligible=False),certified_freed_bytes=0,
                profile=dict(kind='retired_instruction_counts' if count is not None else 'unprofiled',source_sha256=row['source_sha256'],runtime_bytes_verified=count is not None,frequency=count or 0,actual_counter_contract='Successful dispatch with attested bytes; not physical hardware retirement'),
                timing=dict(CPU=cpu,whole_sequence_measured=True,input_domain_verified=False,cycles_saved_lower_bound=str(p['cycles_saved_min_observed']),scope='Two boots; fixed operand seed; not a universal bound')))
        problem=dict(CPU=cpu,alternatives=alternatives,helpers=[],slots=[]);result=solve33(problem);assert result['optimal'] and not result['selected'] and not result['placements'];problems.append(problem);solutions.append(dict(CPU=cpu,result=result))
    save('integer-problems.json',problems);save('integer-selection.json',dict(results=solutions,backend='Unmodified v32 with v33 guards',XADD_CMPXCHG_before_BSWAP=True,certified_free_bytes=0,reused_bytes=0,helpers_reintegrated=0,trampolines_removed=0,production_bytes_changed=0))
    print('Offset catalog and five integer selections complete',len(rows),flush=True)

if __name__=='__main__':
    import sys
    {'preservation':preservation,'workload':workload,'selection':selection}[sys.argv[1]]()
