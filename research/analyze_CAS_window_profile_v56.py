from v56_common import *
from collections import defaultdict

def main(name):
    f=OUT/name;m=read(OUT/(name+'-result.json'));b=read(OUT/'CAS-window-binding.json')
    assert sha(OUT/'CAS-window-predeclared.json')==b['protocol_sha256']and sha(OUT/'CAS-window-targets.json')==b['targets_sha256']and m['observer_sha256']==b['observer_sha256']
    p=f/'V56CAS.BIN';assert sha(p)==m['journal_sha256'];raw=p.read_bytes();assert len(raw)==4096;j=struct.unpack('<1024I',raw)
    cpu=m['CPU'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    checks=dict(magic=j[0]==0x56c55a7a,no_errors=j[1]==0,complete=j[2]==0x56c5d00d,TID=j[3]!=0,counter=j[4]!=0,
        successful_calls=j[5]==512,mismatch_calls=j[6]==512,API=j[7]==0x77f0514c,warmup=j[14]==0 and j[15]==1,
        runtime=m['diagnostic_completed']and m['final_state'][2]==0x43b0d00d)
    examples=[]
    for phase,at in[(27,32),(28,128)]:
        for n in range(16):
            r=list(j[at+n*4:at+n*4+4]);ok=r[2]==r[0]and r[3]==(r[1]if phase==27 else r[0]);examples.append(dict(phase=phase,index=n,raw=r,passed=ok))
    checks['all_saved_examples']=all(e['passed']for e in examples)
    duration={27:((j[11]-j[10])&0xffffffff)/1000,28:((j[13]-j[12])&0xffffffff)/1000}
    byid={t['id']:t for t in read(OUT/'CAS-window-targets.json')['targets']};a=read(f/'route-aggregates.json');assert a['overflow']==a['negative_body']==0
    rows=[];seen=set()
    for v in a['buckets']:
        key=v['phase'],v['target'],v['cpl'];assert key not in seen;seen.add(key);assert v['attempts']==v['completed']+v['faults'];t=byid[v['target']]
        rows.append(dict(**v,module=t['module'],RVA=t['RVA'],labels=t['labels'],source_attested_attempts=v['attempts']-v['byte_mismatch']))
    direct=[r for r in rows if r['phase']in[27,28]and r['target']>185]
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,functional_checks=checks,functional_pass=all(checks.values()),examples=examples,
        journal_sha256=sha(p),aggregate_sha256=sha(f/'route-aggregates.json'),phase_guest_seconds=duration,direct_window_rows=direct,all_phase_PC_CPL_rows=rows,
        actual_original_code_windows_directly_sonded=True,entry_body_return_attempts_not_summed_as_calls=True,
        no_abrt_not_a_generic_retirement_certificate=True,background_threads_included=True,zero_not_unreachable=True,
        coarse_tick_durations_not_an_AB_performance_measurement=True,no_candidate_loaded_or_integrated_speedup_measured=True))
    print('Direct math-window profile functional:',all(checks.values()),'; source-attested windows:',[(r['phase'],r['labels'],r['source_attested_attempts'])for r in direct],flush=True)

if __name__=='__main__':main(sys.argv[1])
