from v56_common import *
from collections import defaultdict

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));binding=read(OUT/'sync-profile-binding-r2.json');target_path=OUT/'sync-profile-targets.json'
    assert sha(target_path)==binding['targets_sha256'];assert sha(OUT/'sync-profile-predeclared-r2.json')==binding['protocol_sha256']
    assert meta['observer_sha256']==binding['observer_sha256']
    cpu=meta['CPU'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    journal=folder/'V56S2.BIN';assert sha(journal)==meta['journal_sha256'];raw=journal.read_bytes();assert len(raw)==8192
    j=struct.unpack('<2048I',raw);checks=dict(magic=j[0]==0x56ca5a7a,no_errors=j[1]==0,complete=j[2]==0x56cad00d,
        valid_main_thread=j[3]!=0,NT4_CS_size=j[4]==24,fresh_objects_completed=j[5]==16,stress_total=j[6]==256,
        class_registered=j[7]!=0,timer_created=j[8]!=0,paint_observed=j[16]>0,timer_observed=j[17]>0,
        runtime_completed=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    fresh=[]
    for n in range(16):
        row=j[32+n*8:40+n*8];ok=row[0]==n and row[1]==0 and 1<=row[2]<=0x7fffffff and row[3]==row[4]==0 and row[5]==2 and row[6]==1 and row[7]==0
        fresh.append(dict(index=n,raw=list(row),passed=ok))
    checks['all_fresh_objects']=all(r['passed']for r in fresh)
    checks['all_stress_threads_joined_and_exit_zero']=all(j[180+n*2]==j[181+n*2]==0 for n in range(4))
    durations={p:((j[b]-j[a])&0xffffffff)/1000 for p,a,b in[(20,10,11),(21,12,13),(22,14,15),(23,18,19)]}
    raw_cases=[]
    def arithmetic(a,b,subtract=False):
        result=((a-b)if subtract else(a+b))&0xffffffff
        sa=a if a<0x80000000 else a-0x100000000;sb=b if b<0x80000000 else b-0x100000000
        signed=sa-sb if subtract else sa+sb
        return (int(a<b)if subtract else int(a+b>0xffffffff))|(4 if(result&255).bit_count()%2==0 else 0)|(16 if((a&15)<(b&15)if subtract else(a&15)+(b&15)>15)else 0)|(64 if result==0 else 0)|(128 if result>>31 else 0)|(2048 if not-0x80000000<=signed<=0x7fffffff else 0)
    checks['raw_cases_complete']=j[9]==80 and j[21]!=0
    for index in range(80):
        r=list(j[256+index*16:272+index*16]);kind,old,desired,comparand,after,saved=r[:6];out=r[6:15]
        wanted=(old+1)&0xffffffff if kind==0 else(old-1)&0xffffffff if kind==1 else(old+desired)&0xffffffff if kind==2 else(desired if comparand==old else old)if kind==3 else desired
        returned=wanted if kind<2 else old
        normal=dict(complete=r[15]==0x56a00000+index,kind=kind==index//16,memory=after==wanted,return_value=out[7]==returned,
            balanced_ESP=out[3]+4==saved,callee_saved=out[0:3]==[0x778899aa,0x66778899,0x55667788]and out[4]==0x44556677)
        expected_flags=arithmetic(old,1)if kind==0 else arithmetic(old,1,True)^1 if kind==1 else arithmetic(old,desired)if kind==2 else arithmetic(comparand,old,True)if kind==3 else 0x44
        source_match=(out[8]&0x8d5)==expected_flags
        classic_regs=(out[6]==j[21]and out[5]==0x33445566)if kind<3 else None
        raw_cases.append(dict(index=index,kind=kind,input_old=old,desired=desired,comparand=comparand,memory_after=after,
            raw_snapshot=out,actual_return_ESP=out[3]+4,checks=normal,source_arithmetic_FLAGS=expected_flags,
            matches_source_arithmetic_FLAGS=source_match,matches_original_scalar_ECX_EDX=classic_regs,
            adapted_CAS_XCHG_original_ISA_flags_not_assumed_a_closed_reference_contract=kind>=3))
    checks['all_raw_API_functional_checks']=all(all(r['checks'].values())for r in raw_cases)
    checks['unchanged_scalar_XADD_architectural_outputs']=all(r['matches_source_arithmetic_FLAGS']and r['matches_original_scalar_ECX_EDX']for r in raw_cases if r['kind']<3)
    byid={r['id']:r for r in read(target_path)['targets']};aggregate=read(folder/'route-aggregates.json')
    assert aggregate['overflow']==aggregate['negative_body']==0
    rows=[];seen=set();transitions=[];unclassified=[];counts=defaultdict(int)
    for b in aggregate['buckets']:
        key=b['phase'],b['target'],b['cpl'];assert key not in seen;seen.add(key)
        assert b['target']in byid and b['attempts']==b['completed']+b['faults']
        t=byid[b['target']];row=dict(**b,module=t['module'],RVA=t['RVA'],labels=t['labels'],kind=t['kind'])
        row['whole_phase_entries_per_guest_second']=b['attempts']/durations[b['phase']]if durations.get(b['phase'],0)>0 else None
        rows.append(row);counts[b['target']]+=b['attempts']
        if b['byte_mismatch']:
            r=dict(target=t,phase=b['phase'],cpl=b['cpl'],unattested_count=b['byte_mismatch'])
            (transitions if t.get('expected_resident_state')or t.get('expected_resident_restored_state')else unclassified).append(r)
    compact=[dict(target=n,module=t['module'],RVA=t['RVA'],labels=t['labels'],attempts=counts[n])for n,t in byid.items()]
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),functional_checks=checks,functional_pass=all(checks.values()),
        source_journal_sha256=sha(journal),aggregate_sha256=sha(folder/'route-aggregates.json'),protocol_binding_sha256=sha(OUT/'sync-profile-binding-r2.json'),
        CPU=cpu,guest_phase_seconds=durations,fresh_cases=fresh,raw_API_cases=raw_cases,raw_capture_qualifier_sha256=sha(OUT/'sync-profile/raw-capture-byte-qualification-r2.json'),paint_count=j[16],timer_count=j[17],
        all_PC_phase_CPL_rows=rows,per_PC_totals=compact,known_transition_unattested=transitions,unclassified_unattested=unclassified,
        no_abrt_completion_may_include_synchronous_UD=True,no_unattested_bytes_counted_as_positive_hits=True,
        same_PC_aliases_not_summed=True,entry_body_return_frontiers_not_summed_as_calls=True,
        zero_count_not_global_unreachability=True,counts_include_other_background_threads=True,
        final_counter_not_a_linearisability_or_lifetime_certificate=True,
        no_candidate_or_integrated_speedup_measured=True,original_system_binary_hashes_require_postrun_verification=True))
    print('Sync/desktop profile functional checks:',all(checks.values()),'; paint/timer',j[16],j[17],'; unclassified mismatches',len(unclassified))
    for r in compact:
        if r['target']>162:print(r['labels'][0],r['attempts'])

if __name__=='__main__':main(sys.argv[1])
