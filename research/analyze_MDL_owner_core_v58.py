from v58_common import *
from MDL_owner_parser_v58 import correlate_trace

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));plan=read(OUT/'MDL-owner/predeclared.json');jp=folder/'V57MDL.BIN';assert sha(jp)==meta['journal_sha256'];j=struct.unpack('<4096I',jp.read_bytes())
    checks=dict(magic=j[0]==0x57d65a7a,finished=j[2]==0x57d6d00d,no_errors=j[1]==0,thread=bool(j[3]),buffers=bool(j[7]and j[8]),freed=j[9]==j[10]==1,
        own_exe=meta['diagnostic_exe_sha256']==plan['exe_sha256'],observer=meta['observer_sha256']==read(OUT/'MDL-owner/native-qualification.json')['new_observer_sha256'],CPU386=meta['CPU'].get('family')=='am386dx'and meta['CPU'].get('hz')==40000000 and meta['CPU'].get('cpu_debug_regs_486')==0,runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    jobs=[]
    for job in range(4):
        if job>=2 and not j[5]:jobs.append(dict(job=job,optional_NTFS_absent=j[6]==1,executed=False));continue
        h=16+job*16;size=8192 if job%2==0 else 131072;rows=[]
        for n in range(16):
            a=256+job*256+n*16;good=list(j[a:a+9])==[n,0,1,size,1,0,1,size,0]and list(j[a+9:a+12])==[0,0,0];rows.append(dict(round=n,passed=good,raw=list(j[a:a+12])))
        jobs.append(dict(job=job,executed=True,phase=46+job,size=size,drive=chr(j[h]),checks=dict(owned=j[h+1]==1,no_create_error=j[h+2]==0,identity=j[h+3]==46+job and j[h+4]==size,
            rounds=j[h+5]==16,closed=j[h+6]==1,deleted=j[h+7]==1,data=all(x['passed']for x in rows)),rows=rows))
    checks['files']=all(all(x['checks'].values())if x['executed']else x['optional_NTFS_absent']for x in jobs)
    trace=folder/'phase-and-init-events.jsonl';correlated=correlate_trace(plan,trace)
    summary=dict(time_UTC=utcnow(),checks=checks,functional_workload_pass=all(checks.values()),jobs=jobs,**correlated,
        exact_generation_correlation_not_assumed_from_aggregate_balance=True,provider_reuse_before_IoFreeMdl_return_can_be_legitimate=True,
        provider_linearization_fault_cleanup_ownership_and_full_allocation_extent_not_certified=True,header_samples64bytes_not_full_PFN_array=True,
        no_free_return_dereference_introduced=True,no_candidate_or_MDL_change_loaded=True,no_OS_speedup_or_admission=True,
        journal_sha256=sha(jp),trace_sha256=sha(trace),analyzer_sha256=sha(Path(__file__)),protocol_sha256=sha(OUT/'MDL-owner/predeclared.json'))
    emit(name+'-analysis.json',summary)
    print('MDL generation trace: workload',all(checks.values()),'events',correlated['target_events'],'allocated generations',correlated['allocation_generations'],'free completions',correlated['free_invocations_completed'],'cap',correlated['event_cap_reached_or_ambiguous'],'header failures',len(correlated['header_failures']),'identity',correlated['bad_identity_events'],flush=True)


if __name__=='__main__':main(sys.argv[1])
