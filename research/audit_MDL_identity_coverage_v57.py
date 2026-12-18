"""Coverage supplement; never turn unidentified observations into lifetime certificates."""
from v57_common import *
from collections import Counter,defaultdict


def main():
    name='MDL-generation386-r1';analysis_path=OUT/(name+'-analysis.json');analysis=read(analysis_path)
    trace=OUT/name/'phase-and-init-events.jsonl';assert sha(trace)==analysis['trace_sha256']
    plan_path=OUT/'MDL-generation-predeclared.json';plan=read(plan_path);labels={r['id']:r['label']for r in plan['targets']}
    phase=0;bad_phase=Counter();bad_label=Counter();raw=Counter();free_events=defaultdict(list);allocation_returns=[]
    for line in trace.read_text().splitlines():
        event=json.loads(line)
        if event['type']=='block_start':phase=event['id'];continue
        if event['type']=='block':phase=0;continue
        if event['type']!='event':continue
        label=labels[event['id']];valid=bool(event['identity'][0]and event['identity'][-1])
        raw[(phase,label)]+=1
        if not valid:bad_phase[phase]+=1;bad_label[label]+=1
        if event['fault']:continue
        if label=='free-entry':free_events[event['args'][1]].append(dict(tsc=event['tsc'],phase=phase,identity_valid=valid,identity=event['identity']))
        if label=='allocate-return':allocation_returns.append(dict(tsc=event['tsc'],phase=phase,pointer=event['before'][0],identity_valid=valid))
    assert sum(bad_phase.values())==analysis['bad_identity_events']
    unresolved=[]
    for generation in analysis['generations']:
        if not generation['reuse_class'].startswith('UNRESOLVED'):continue
        prior=analysis['generations'][generation['previous_generation']]
        between=[row for row in free_events[generation['pointer']]if prior['allocate_return_tsc']<row['tsc']<generation['allocate_entry_tsc']]
        intermediate=[row for row in allocation_returns if row['pointer']==generation['pointer']and prior['allocate_return_tsc']<row['tsc']<generation['allocate_return_tsc']]
        unresolved.append(dict(generation_id=generation['id'],pointer=generation['pointer'],phase=generation['phase'],
            prior_valid_generation_id=prior['id'],free_entry_observations_between=between,
            other_allocation_return_observations_between=intermediate,
            classification='Observed free-entry with unqualified identity; not missing from raw trace'if between else'No free-entry observed in this interval; keep unresolved',
            unknown_free_not_automatically_joined_to_prior_generation=True))
    counts=Counter(row['classification']for row in unresolved)
    raw_allocate=sum(v for(k,label),v in raw.items()if label=='allocate-entry')
    raw_free=sum(v for(k,label),v in raw.items()if label=='free-entry')
    source=ROOT/'performance-v55/aggregate-observer-r2/nt4_profile_v32.h'
    emit('MDL-generation-identity-coverage-supplement.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        analysis_sha256=sha(analysis_path),trace_sha256=sha(trace),identity_reader_header_sha256=sha(source),
        bad_identity_events_by_phase=dict(bad_phase),bad_identity_events_by_target=dict(bad_label),
        raw_allocate_entry_observations=raw_allocate,raw_free_entry_observations=raw_free,
        valid_identity_allocations=analysis['allocation_generations'],valid_identity_free_completions=analysis['free_invocations_completed'],
        allocation_entry_identity_coverage=analysis['allocation_generations']/raw_allocate,
        free_entry_identity_coverage=(raw_free-bad_label['free-entry'])/raw_free,
        unresolved_reuse_cases=len(unresolved),unresolved_classification_counts=dict(counts),unresolved_cases=unresolved,
        original_label_clarification='UNRESOLVED_repeat_pointer_without_observed_IoFreeMdl_entry means without an identity-qualified joined free entry; the raw trace can contain a free entry rejected by identity qualification.',
        identity_failure_stage_not_recorded=True,
        identity_reader_checks='Paging/PE mode, hardware-present PCR/KTHREAD/EPROCESS, object type bytes, PID/TID, TEB identities in CPL3, process and thread birth-time ordering; unsuccessful path returns no usable identity.',
        not_assumed_to_be_missing_or_corrupt_guest_object=True,
        raw_balanced_counts_not_ownership_or_lifetime_proof=True,
        no_unknown_identity_relaxed_no_automatic_frame_join=True,
        next_probe='Versioned RO identity failure-stage and raw candidate KTHREAD/EPROCESS/PID/TID/birth values; qualify before a new targeted cohort, no accepted workload replay solely for matching counts.',
        no_guest_CPU_or_accepted_query_replay=True))
    print('MDL identity coverage:',dict(bad_phase),'unresolved',dict(counts),'raw alloc/free',raw_allocate,raw_free,flush=True)


if __name__=='__main__':main()
