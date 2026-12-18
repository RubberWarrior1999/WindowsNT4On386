from v57_common import *
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main(name):
    f=OUT/name;meta=read(OUT/(name+'-result.json'));journal=f/'V57CTX.BIN';assert sha(journal)==meta['journal_sha256'];j=struct.unpack('<2048I',journal.read_bytes());r=read(f/'reports/run/result.json');probe=read(f/'entry-contexts.json')
    checks=dict(magic=j[0]==0x57e15a7a,finished=j[2]==0x57e1d00d,no_errors=j[1]==0,TID=j[3]!=0,
        runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d,observer=meta['observer_sha256']==read(OUT/'context-domain-observer-build.json')['exe_sha256'])
    files=[]
    for phase,header in [(40,16),(41,32)]:
        if phase==41 and not j[5]:files.append(dict(phase=41,optional_ntfs_absent=j[6]==1,executed=False));continue
        good=j[header+1]==1 and j[header+4]==32 and bool(j[header+6])and bool(j[header+7])
        for n in range(32):
            at=128+(phase-40)*320+n*8;good=good and j[at]==n and j[at+1]==0 and j[at+2]==1 and j[at+3]==4096 and j[at+4]==1 and j[at+5]==1 and j[at+6]==4096 and j[at+7]==0
        files.append(dict(phase=phase,drive=chr(j[header]),executed=True,rounds=j[header+4],pass_checks=bool(good),guest_ms=(j[header+5]-j[header+3])&0xffffffff))
    checks['files']=all(x.get('pass_checks',x.get('optional_ntfs_absent',False))for x in files);checks['memory']=j[49]==16 and all(j[800+n*8+2]and j[800+n*8+4]==(j[800+n*8+1]//256)*32640 and j[800+n*8+5]for n in range(16))
    owners={};md=Cs(CS_ARCH_X86,CS_MODE_32)
    direct=read(OUT/'context-zero20/direct-caller-census.json')
    kernel=next(x['base']for x in r['loaded_kernel_modules']if x['module'].lower()=='ntoskrnl.exe')
    for row in direct['records']:owners[kernel+row['call_RVA']+5]=dict(module='ntoskrnl.exe',call_RVA=row['call_RVA'],source_context_relation_bound=row['saved_context_equals_helperSP_plus20'])
    consumers=read(OUT/'context-zero20/import-consumers/caller-bindings.json')
    for module in consumers['modules']:
        loaded=next((x for x in r['loaded_kernel_modules']if x['module'].lower()==module['module']),None)
        if not loaded:continue
        for row in module['prefixes']:
            op=list(md.disasm(bytes.fromhex(row['prefix_bytes']),row['prefix_RVA']))[-1]
            owners[loaded['base']+row['call_RVA']+op.size]=dict(module=module['module'],call_RVA=row['call_RVA'],source_context_relation_bound=row['context_equals_helperSP_plus20'])
    required=0xffff;phasecounts=defaultdict(int);eligible=defaultdict(int);callers=defaultdict(int);unknown=[];properties=[];segments={}
    for b in probe['buckets']:
        phasecounts[b['phase']]+=b['hits'];ok=(b['properties']&required)==required
        if ok:eligible[b['phase']]+=b['hits']
        owner=owners.get(b['return_PC']);callers[(b['phase'],owner['module']if owner else'UNKNOWN',b['return_PC'])]+=b['hits']
        if not owner:unknown.append(dict(phase=b['phase'],return_PC=b['return_PC'],hits=b['hits']))
        if not ok:properties.append(b)
        segments[tuple(b['segments_and_TR'])]=True
    events=[json.loads(x)for x in(f/'phase-and-init-events.jsonl').read_text().splitlines()];starts={x['id']for x in events if x.get('type')=='block_start'};ends={x['id']for x in events if x.get('type')=='block'}
    required_phases={40,42}|({41}if j[5]else set());checks['phase_boundaries']=required_phases<=starts and required_phases<=ends
    checks['new_format']=probe['format']=='NT4-v57-domain-context-1'and probe['hits']>0;checks['probe_integrity']=probe['byte_mismatch']==probe['overflow']==0 and sum(phasecounts.values())==probe['hits']and probe['target_PC']==0x801f2c40
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,functional_workload_pass=all(checks.values()),files=files,memory_rounds=j[49],
        observed_helper_entries=probe['hits'],entries_by_phase=dict(phasecounts),preliminary_required_property_entries_by_phase=dict(eligible),preliminary_property_mask=required,
        caller_rows=[dict(phase=k[0],module=k[1],return_PC=k[2],observed_entries=v)for k,v in sorted(callers.items())],unknown_callers=unknown,
        outside_preliminary_predicate=properties,actual_cached_segment_classes=[list(k)for k in segments],
        segment_order=['SS','DS','ES','TR'],segment_fields=['selector','base','limit','limit_low','limit_high','access','ar_high'],
        preliminary_predicate_not_admission_or_lifetime_certificate=True,
        entry_not_return_or_completion_count=True,no_instruction_frontiers_summed_as_calls=True,
        counts_are_persisted_observations_not_universal_frequency=True,boot_phase0_tail_may_be_censored=True,
        phase_changes_in_closed_trace_confirmed_but_no_independent_per_hit_completion_frames=True,
        no_candidate_loaded_no_AB_API_or_OS_speedup=True,CPU=meta['CPU'],
        journal_sha256=sha(journal),context_probe_sha256=sha(f/'entry-contexts.json'),phase_trace_sha256=sha(f/'phase-and-init-events.jsonl'),
        protocol_sha256=sha(OUT/'context-domain-profile-predeclared.json')))
    print('NT4 context profile:',all(checks.values()),'entries',probe['hits'],'phase',dict(phasecounts),'preliminary',dict(eligible),'unmatched callers',len(unknown),'segment classes',len(segments),flush=True)

if __name__=='__main__':main(sys.argv[1])
