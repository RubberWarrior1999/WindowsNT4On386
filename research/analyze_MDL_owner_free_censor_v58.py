"""Pointer/time candidates explain censoring; never complete an identity-free lifetime."""
from v58_common import *
from MDL_owner_key_v58 import owner_key
from collections import defaultdict,Counter

def main():
    old=OUT/'MDL-owner386-r1-analysis.json';analysis=read(old);plan=read(OUT/'MDL-owner/predeclared.json');trace=OUT/'MDL-owner386-r1/phase-and-init-events.jsonl';assert sha(trace)==analysis['trace_sha256']
    targets={r['id']:r['label']for r in plan['targets']};returns=defaultdict(list);frees=defaultdict(list);phase=0;ordinal=0;last_tsc=0;raw_counts=Counter()
    for line in trace.read_text().splitlines():
        e=json.loads(line)
        if e['type']=='block_start':phase=e['id'];continue
        if e['type']=='block':phase=0;continue
        if e['type']!='event':continue
        ordinal+=1;last_tsc=max(last_tsc,e['tsc']);label=targets[e['id']]
        if e['fault']or label not in['allocate-return','free-entry']:continue
        identity,reason=owner_key(e);pointer=e['before'][0]if label=='allocate-return'else e['args'][1]
        row=dict(ordinal=ordinal,tsc=e['tsc'],phase=phase,pointer=pointer,identity_qualified=identity is not None,identity_failure=reason,observer_reason=e['owner_identity58']['reason'])
        (returns if label=='allocate-return'else frees)[pointer].append(row);raw_counts[label]+=1
    open_generations=[g for g in analysis['generations']if g['state']!='OBSERVED_IoFreeMdl_RETURNED'];rows=[];classes=Counter();reasons=Counter()
    for g in open_generations:
        ptr=g['pointer'];matches=[r for r in returns[ptr]if r['tsc']==g['allocate_return_tsc']and r['identity_qualified']];assert len(matches)==1,(g['id'],matches)
        start=matches[0];following=[r for r in returns[ptr]if r['ordinal']>start['ordinal']];stop=min(following,key=lambda r:r['ordinal'])if following else None
        candidates=[f for f in frees[ptr]if f['ordinal']>start['ordinal']and(stop is None or f['ordinal']<stop['ordinal'])]
        category=('unqualified_free_entry_candidate_before_next_raw_allocation'if any(not c['identity_qualified']for c in candidates)else'qualified_free_entry_candidate_not_joined'if candidates else'no_free_entry_candidate_in_observed_interval')
        classes[category]+=1
        for c in candidates:reasons[c['observer_reason']]+=1
        rows.append(dict(generation_id=g['id'],pointer=ptr,original_state=g['state'],qualified_allocate_return=start,next_raw_allocate_return=stop,candidate_free_entries=candidates,classification=category,
            lifetime_not_closed=True,pointer_and_order_only_not_identity_or_provider_proof=True))
    assert len(open_generations)==128 and len(rows)==128
    emit('MDL-owner/unjoined128-free-entry-censor-analysis.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),source_analysis_sha256=sha(old),trace_sha256=sha(trace),events=ordinal,raw_counts=dict(raw_counts),open_qualified_generations=128,
        classifications=dict(classes),candidate_observer_reasons={str(k):v for k,v in sorted(reasons.items())},rows=rows,
        exact_existing_generation_state_and_identity_unchanged=True,no_same_pointer_free_return_join_or_provider_lifetime_inferred=True,
        next_raw_allocation_including_unqualified_used_as_right_bound=True,phase0_is_unscoped_not_automatically_boot=True,
        no_read_of_freed_MDL_memory=True,no_CPU_OS_SMT_or_accepted_campaign_replay=True,no_leak_or_optimization_claim=True))
    print('Unjoined128 MDL pointer/time censor classes:',dict(classes),'candidate observer reasons',dict(reasons))

if __name__=='__main__':main()
