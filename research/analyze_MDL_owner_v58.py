"""Same-new-event legacy/owner coverage, followed by separate owner generation parsing."""
from v58_common import *
from MDL_owner_key_v58 import owner_key
from collections import Counter

def main(name):
    folder=OUT/name;trace=folder/'phase-and-init-events.jsonl';plan=read(OUT/'MDL-owner/predeclared.json')
    counts=Counter();legacy_reasons=Counter();new_from_old=Counter();phase=0;events=0;malformed=[];examples=[]
    for line in trace.read_text().splitlines():
        e=json.loads(line)
        if e['type']=='block_start':phase=e['id'];continue
        if e['type']=='block':phase=0;continue
        if e['type']!='event':continue
        events+=1;key,reason=owner_key(e);old=e['identity'][-1];d=e.get('identity_diagnostic',{});legacy_reason=d.get('reason')
        counts[(phase,reason)]+=1;legacy_reasons[(phase,str(legacy_reason))]+=1
        if d.get('agrees_with_original')!=1 or d.get('qualified_status')!=old:malformed.append(dict(event=events,kind='legacy_diagnostic_disagrees'))
        if reason.startswith('malformed'):malformed.append(dict(event=events,kind=reason))
        if key is not None and not old:
            new_from_old[str(legacy_reason)]+=1
            if len(examples)<24:examples.append(dict(event=events,phase=phase,PC=e['pc'],CR3=e['dir'],owner_key=list(key),APC_process=e['owner_identity58']['APC_process'],APC_PID=e['owner_identity58']['APC_PID'],legacy_reason=legacy_reason))
    checks=dict(no_malformed_schema_or_inconsistent_legacy_diagnostic=not malformed,
        newly_qualified_legacy_rejections_explained_by_APC_PID_gate=set(new_from_old).issubset({'17'}),
        independent_native_qualification=read(OUT/'MDL-owner/native-qualification.json')['passed'],
        exact_key_source=sha(ROOT/'MDL_owner_key_v58.py')==plan['owner_key_sha256'])
    emit(name+'-identity-coverage.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),trace_sha256=sha(trace),events=events,
        eligible_by_phase_and_reason=[dict(phase=k[0],reason=k[1],events=v)for k,v in sorted(counts.items())],
        legacy_first_failure_by_phase=[dict(phase=k[0],reason=k[1],events=v)for k,v in sorted(legacy_reasons.items())],
        newly_owner_qualified_legacy_rejected_by_gate=dict(new_from_old),examples=examples,malformed=malformed,
        comparison_is_same_new_events_not_transfer_to_old76490events=True,old26155unqualified_events_remain_unqualified_in_sealed_parent=True,
        no_unique_global_lifetime_or_implicit_provider_linearization_certificate=True,no_speedup_or_kernel_change=True))
    assert all(checks.values()),'Retain diagnostics; do not promote malformed or unexplained owner events'
    from analyze_MDL_owner_core_v58 import main as core
    core(name)
    print('New same-event owner coverage; legacy-rejected owner-qualified',dict(new_from_old),'of',events,'events; old cohort untouched',flush=True)

if __name__=='__main__':main(sys.argv[1])
