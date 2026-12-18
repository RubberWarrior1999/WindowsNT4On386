"""Preserve r1's completed phases and dynamic observations without accepting the incomplete campaign."""
from v55_common import *
from collections import Counter
from analyze_system_routes_v55 import describe

def main():
    name='system-route-profile386-r1';folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    assert meta['diagnostic_completed']and meta['final_state'][2]==0x43b0bad0 and not meta['system_candidate_integrated']
    cpu=meta['CPU'];assert cpu['status']=='OBSERVED'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    journal=folder/'V55SYS.BIN';raw=journal.read_bytes();assert len(raw)==65536 and sha(journal)==meta['journal_sha256']
    j=struct.unpack('<16384I',raw);assert j[:4]==(0x55aada7a,26,1,0x55aad00d)and j[9:11]==(1193182,0)
    rows=[list(j[64+i*32:96+i*32])for i in range(j[1])]
    assert Counter(r[0]for r in rows)=={1:7,2:6,10:8,11:1,12:1,14:1,15:1,31:1}
    phases=[]
    for p in range(1,7):
        start=[r for r in rows if r[:2]==[1,p]];end=[r for r in rows if r[:2]==[2,p]]
        assert len(start)==len(end)==1
        phases.append(dict(phase=p,start_tick=start[0][2],end_tick=end[0][2],duration_ms=(end[0][2]-start[0][2])&0xffffffff))
    assert {r[2]for r in rows if r[0]==10}==set(range(8))
    for r in rows:
        if r[0]==10:assert r[1]==2 and r[3]and r[4]and r[5:9]==[0,0,1,0x55aa0001]
        if r[0]==11:assert r[1]==3 and r[2]==512
        if r[0]==12:assert r[1]==4 and r[2]and r[3]==0
        if r[0]==15:assert r[1]==6 and r[2]and r[3]and r[2]!=r[3]and r[4]==0
        if r[0]==14:
            h=2166136261
            for block in range(64):
                for k in range(4096):h=((h^((block*17+k*13+7)&255))*16777619)&0xffffffff
            assert r[1]==5 and r[2:5]==[262144,0,h]
    end=rows[-1];assert end[:4]==[31,7,0,3]and end[5]==j[11]
    agg=read(folder/'route-aggregates.json');assert agg['overflow']==agg['negative_body']==0
    targets=read(OUT/'active-route-targets-r2.json');byid={t['id']:t for t in targets['targets']}
    frequencies=[]
    for b in agg['buckets']:
        assert b['attempts']==b['completed']+b['faults']and b['target']in byid
        target=byid[b['target']];phase=next((p for p in phases if p['phase']==b['phase']),None)
        frequencies.append(dict(**b,module=target['module'],RVA=target['RVA'],labels=target['labels'],kind=target['kind'],
            phase_entry_rate_per_guest_second=1000*b['attempts']/phase['duration_ms']if phase and phase['duration_ms']else None,
            rate_scope='Whole logical phase across CPU activity; GetTickCount granularity retained; not exclusive causal call rate'))
    events=[json.loads(s)for s in(folder/'phase-and-init-events.jsonl').read_text().splitlines()]
    boots=[e for e in events if e['type']=='event'];binding=read(OUT/'stock-CPU-selection-binding.json');init=[]
    base=0x80100000
    for s in binding['selections']:
        for field in['original_NT4_initialization_byte_store','original_NT4_initialization_offset_store']:
            matches=[e for e in boots if e['pc']==base+s[field]];assert len(matches)==1
            e=matches[0];expected=base+s['selected_target']if field.endswith('byte_store')else(s['selected_target']-s['entry']-5)&0xffffffff
            assert e['fault']==0 and e['sequential']==1 and e['cpl']==0 and e['before'][0]==base+s['entry']and e['before'][1]==expected
            init.append(dict(entry=s['entry'],target=s['selected_target'],store=s[field],event=e))
    assert len(boots)==8
    emit(name+'-partial-analysis.json',dict(status='INCOMPLETE_DUE_TO_HARNESS_WAITALL_FALSE_NEGATIVE',
        journal_sha256=sha(journal),aggregate_sha256=sha(folder/'route-aggregates.json'),
        target_spec_sha256=sha(OUT/'active-route-targets-r2.json'),source_result_sha256=sha(OUT/(name+'-result.json')),
        CPU=cpu,rows=rows,completed_phase_windows=phases,completed_phase_checks_passed=True,
        phases_1_to_6_not_to_be_repeated_without_new_obligation=True,
        observed_WaitAll_return=3,WaitAll_return_is_in_documented_success_range=True,
        history_rows_missing_so_no_linearizability_claim=True,AA_timing_not_reached=True,
        official_reference='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects',
        frequencies=frequencies,original_initialization_stores=init,
        original_NT4_four_fallback_redirects_executed=True,
        byte_mismatches=sum(b['byte_mismatch']for b in agg['buckets']),
        entry_instruction_completion_is_not_function_return_or_universal_retirement=True,
        no_kernel_or_Interlocked_failure_inferred_from_harness_error=True,
        campaign_passed=False,system_candidate_admitted=False,system_candidate_integrated=False))
    interesting=['SListPop-native-UP','SListPush-native-UP','Compare64-native-UP','ExInterlockedAddLargeInteger',
        'ExInterlockedAddLargeStatistic','CPU-detector-adaptation','CPU-compatible-adaptation','generic-UD-assistance-dispatch']
    for label in interesting:
        selected=[b for b in frequencies if label in b['labels']]
        print(label,sum(b['attempts']for b in selected),'attested entries;',[(b['phase'],b['attempts'])for b in selected],flush=True)
    print('Partial cohort: six completed OS phases preserved; eight original init writes executed; no history or A/A admission',flush=True)

if __name__=='__main__':main()
