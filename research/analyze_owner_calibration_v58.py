"""Independent owner schema calibration plus architectural/timing neutrality twin."""
from v58_common import *

def main(gate_name,twin_name):
    base=OUT/'MDL-owner/calibration';g=base/'gates'/gate_name;t=base/'twin'/twin_name
    gr=read(g/'reports/rom/result.json');tr=read(t/'reports/rom/result.json');plan=read(OUT/'MDL-owner/native-qualification/predeclared.json')
    events=[json.loads(s)for s in(g/'events.jsonl').read_text().splitlines()if json.loads(s)['type']=='event'];rows=[]
    for c,e in zip(plan['cases'],events):
        d=e.get('identity_diagnostic',{});owner=e.get('owner_identity58',{});identity=owner.get('identity',[])
        checks=dict(case=e['before'][3]==c['id']and e['before'][0]==c['expected_reason'],legacy_reason=d.get('reason')==c['expected_reason'],
            legacy_status=d.get('qualified_status')==c['qualified_status']and e['identity'][-1]==c['qualified_status'],
            original_agreement=d.get('agrees_with_original')==1,owner_schema=owner.get('schema')=='NT4-owner-58',
            owner_reason=owner.get('reason')==c['owner_expected_reason'],owner_status=len(identity)==9 and identity[-1]==c['owner_expected_status'],
            legacy_relation=owner.get('legacy_relation')==c['expected_legacy_relation'],no_fault=e['fault']==0)
        if c['case_kind']==117:checks.update(attached_context_separate=owner.get('APC_PID')==8 and identity[2]==2,
            true_owner_pointer=identity[1]==0x80030000,new_identity_not_legacy_reclassification=e['identity'][-1]==0 and identity[-1]==1)
        rows.append(dict(id=c['id'],kind=c['case_kind'],checks=checks,passed=all(checks.values()),legacy_diagnostic=d,owner=owner,original_identity=e['identity']))
    ref=PARENT/'context-domain-calibration/twin/r1';old=read(ref/'reports/rom/result.json')
    def stripped(p):
        rows=[]
        for line in p.read_text().splitlines():
            r=json.loads(line);r.pop('identity_diagnostic',None);r.pop('owner_identity58',None);rows.append(r)
        return rows
    old_trace=ref/'boundaries.jsonl';new_trace=t/'events.jsonl'
    checks=dict(gate_complete=gr['marker']=='0x58d1d00d'and gr['records_completed']==len(plan['cases']),gate_count=len(events)==len(plan['cases']),
        gate_cases=all(r['passed']for r in rows),twin_complete=tr['marker']==old['marker']=='0x57f1d00d'and tr['records_completed']==old['records_completed']==2,
        twin_rows=tr['rows']==old['rows'],twin_fixture=tr['fixture_header']==old['fixture_header'],
        twin_RAM=sha(t/'reports/rom/guest-ram.bin')==sha(ref/'reports/rom/guest-ram.bin'),
        twin_architectural_cycles_and_events=stripped(new_trace)==stripped(old_trace))
    for name,r in [('gates',gr),('twin',tr)]:
        cpu=r['effective_cpu_model'];checks[name+'_CPU']=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0
    emit('MDL-owner/native-qualification.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),gate_rows=rows,
        new_observer_sha256=sha(OUT/'MDL-owner/observer-r1/86Box.exe'),host_qualification_sha256=sha(OUT/'MDL-owner/host-qualification.json'),
        field_binding_sha256=sha(OUT/'MDL-identity/APC-versus-owner-native-binding.json'),gate_result_sha256=sha(g/'reports/rom/result.json'),
        gate_events_sha256=sha(g/'events.jsonl'),twin_result_sha256=sha(t/'reports/rom/result.json'),sealed_reference_result_sha256=sha(ref/'reports/rom/result.json'),
        sealed_reference_trace_sha256=sha(old_trace),reference_cohort_not_replayed=True,
        old_identity_acceptance_predicate_and_old_traces_unchanged=True,
        new_owner_schema_requires_separate_new_cohort_parser=True,no_old26155events_reclassified=True,
        actual_NT4_owner_identity_distribution_not_yet_measured=True,no_PIT_campaign_or_system_optimization=True))
    print('Owner native gate/twin qualification',all(checks.values()),[k for k,v in checks.items()if not v],flush=True)

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
