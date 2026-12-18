from v56_common import *
from collections import defaultdict

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));binding=read(OUT/'Try-profile-binding-r2.json')
    assert sha(OUT/'Try-profile-targets.json')==binding['targets_sha256']and sha(OUT/'Try-profile-predeclared-r2.json')==binding['protocol_sha256']
    assert meta['observer_sha256']==binding['observer_sha256'];cpu=meta['CPU']
    assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    path=folder/'V56TRY.BIN';assert sha(path)==meta['journal_sha256'];raw=path.read_bytes();assert len(raw)==8192;j=struct.unpack('<2048I',raw)
    checks=dict(magic=j[0]==0x56af5a7a,no_errors=j[1]==0,complete=j[2]==0x56afd00d,main_thread=j[3]!=0,
        NT4_CS_size=j[4]==24,objects_completed=j[5]==32,explicit_calls=j[6]==96,CS_pointer=j[7]!=0,
        Try_export_address=j[12]==0x77f67708,runtime_completed=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    cases=[]
    for n in range(32):
        r=list(j[64+n*16:80+n*16]);ok=(r[0]==n and r[1]!=0 and r[2:5]==[0,1,j[3]]and r[5]!=0 and r[6:9]==[1,2,j[3]]and r[9:12]==[0,0,0]and r[12:15]==[0,1,j[3]]and r[15]==0x56af0001)
        cases.append(dict(index=n,raw=r,passed=ok))
    checks['all_case_states_and_joins']=all(c['passed']for c in cases)
    duration=((j[9]-j[8])&0xffffffff)/1000
    targets=read(OUT/'Try-profile-targets.json')['targets'];byid={t['id']:t for t in targets};agg=read(folder/'route-aggregates.json');assert agg['overflow']==agg['negative_body']==0
    totals=defaultdict(lambda:dict(attempts=0,attested=0,unattested=0,completed_no_abrt=0,faults=0));rows=[];seen=set()
    for b in agg['buckets']:
        key=b['phase'],b['target'],b['cpl'];assert key not in seen;seen.add(key)
        assert b['attempts']==b['completed']+b['faults']and b['byte_mismatch']<=b['attempts'];t=byid[b['target']]
        row=dict(**b,module=t['module'],RVA=t['RVA'],labels=t['labels'],byte_attested_attempts=b['attempts']-b['byte_mismatch'])
        rows.append(row)
        if b['phase']!=24:continue
        a=totals[b['target']];a['attempts']+=b['attempts'];a['attested']+=row['byte_attested_attempts'];a['unattested']+=b['byte_mismatch'];a['completed_no_abrt']+=b['completed'];a['faults']+=b['faults']
    compact=[dict(target=t['id'],module=t['module'],RVA=t['RVA'],labels=t['labels'],**totals[t['id']])for t in targets]
    def count(module,rva):return next(c['attested']for c in compact if c['module']==module and c['RVA']==rva)
    frontiers=dict(instruction_attempt=count('ntdll.dll',0x7716),guard_entry=count('ntoskrnl.exe',0xea981),worker_entry=count('ntoskrnl.exe',0xeaaa1),
        success_arm=count('ntoskrnl.exe',0xeaaab),failure_reload=count('ntoskrnl.exe',0xeaab2),saved_EIP_advance=count('ntoskrnl.exe',0xeaac7),
        common_return_transfer=count('ntoskrnl.exe',0xeaacb),free_return=count('ntdll.dll',0x7732),other_owner_return=count('ntdll.dll',0x7742),recursive_return=count('ntdll.dll',0x7751))
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,functional_checks=checks,functional_pass=all(checks.values()),cases=cases,
        journal_sha256=sha(path),aggregate_sha256=sha(folder/'route-aggregates.json'),protocol_binding_sha256=sha(OUT/'Try-profile-binding-r2.json'),
        phase24_guest_seconds=duration,phase24_source_attested_frontiers=frontiers,phase24_per_PC=compact,all_phase_PC_CPL_rows=rows,
        no_abrt_completion_not_proof_of_retirement=True,counts_include_background_threads_and_not_per_call_pairing=True,
        source_unattested_attempts_separate_not_positive_evidence=True,zero_counts_not_global_unreachability=True,
        not_a_linearizability_or_lifetime_or_debug_fault_or_physical_certificate=True,no_new_system_candidate_or_integrated_speedup=True))
    print('Try targeted profile functional:',all(checks.values()),';96 explicit calls;',frontiers,flush=True)

if __name__=='__main__':main(sys.argv[1])
