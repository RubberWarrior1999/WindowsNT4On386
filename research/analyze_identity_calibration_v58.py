"""Bind new native diagnostics and twin neutrality, retaining every mismatch."""
from v58_common import *

def main(gate_name,twin_name):
    base=OUT/'MDL-identity/calibration';g=base/'gates'/gate_name;t=base/'twin'/twin_name
    gr=read(g/'reports/rom/result.json');tr=read(t/'reports/rom/result.json');plan=read(OUT/'MDL-identity/native-qualification/predeclared.json')
    events=[json.loads(s)for s in(g/'events.jsonl').read_text().splitlines()if json.loads(s)['type']=='event'];rows=[]
    for c,e in zip(plan['cases'],events):
        d=e.get('identity_diagnostic',{});checks=dict(case=e['before'][3]==c['id']and e['before'][0]==c['expected_reason'],
            reason=d.get('reason')==c['expected_reason'],qualified_status=d.get('qualified_status')==c['qualified_status'],
            unchanged_original_identity=e['identity'][-1]==c['qualified_status']and d.get('agrees_with_original')==1,
            no_fault=e['fault']==0,raw_fields=len(d.get('raw',[]))==20)
        rows.append(dict(id=c['id'],expected_reason=c['expected_reason'],checks=checks,passed=all(checks.values()),observed_diagnostic=d,original_identity=e['identity']))
    # Same accepted payload, new observer only. The sealed parent control is not rerun.
    ref=PARENT/'context-domain-calibration/twin/r1';old=read(ref/'reports/rom/result.json')
    def stripped(p):
        rows=[]
        for line in p.read_text().splitlines():
            r=json.loads(line);r.pop('identity_diagnostic',None);rows.append(r)
        return rows
    old_trace=ref/'boundaries.jsonl';new_trace=t/'events.jsonl'
    checks=dict(gate_complete=gr['marker']=='0x58d1d00d'and gr['records_completed']==len(plan['cases']),
        gate_count=len(events)==len(plan['cases']),all_gate_cases=all(r['passed']for r in rows),
        twin_complete=tr['marker']==old['marker']=='0x57f1d00d'and tr['records_completed']==old['records_completed']==2,
        twin_rows=tr['rows']==old['rows'],twin_fixture=tr['fixture_header']==old['fixture_header'],
        twin_RAM=sha(t/'reports/rom/guest-ram.bin')==sha(ref/'reports/rom/guest-ram.bin'),
        twin_architectural_cycles_and_events=stripped(new_trace)==stripped(old_trace))
    for name,r in [('gates',gr),('twin',tr)]:
        cpu=r['effective_cpu_model'];checks[name+'_CPU']=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0
    emit('MDL-identity/native-qualification.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),gate_rows=rows,
        new_observer_sha256=sha(OUT/'MDL-identity/observer-r1/86Box.exe'),host_qualification_sha256=sha(OUT/'MDL-identity/host-qualification.json'),
        gate_result_sha256=sha(g/'reports/rom/result.json'),gate_events_sha256=sha(g/'events.jsonl'),twin_result_sha256=sha(t/'reports/rom/result.json'),
        sealed_reference_result_sha256=sha(ref/'reports/rom/result.json'),sealed_reference_trace_sha256=sha(old_trace),
        reference_cohort_not_rerun=True,all27failure_reasons_not_claimed_natively=True,actual_NT4_identity_distribution_still_unobserved=True,
        no_384sample_PIT_replay_no_system_optimization=True))
    print('Identity native gates/twin qualification',all(checks.values()),[k for k,v in checks.items()if not v],flush=True)

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
