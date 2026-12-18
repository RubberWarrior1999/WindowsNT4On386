"""Explain remaining raw identity failures and compare schemas on one new trace."""
from v58_common import *
from collections import Counter


def main():
    name='MDL-owner386-r1';plan=read(OUT/'MDL-owner/predeclared.json');analysis=read(OUT/(name+'-analysis.json'))
    trace=OUT/name/'phase-and-init-events.jsonl';assert sha(trace)==analysis['trace_sha256']
    legacy_source=ROOT/'analyze_MDL_generation_v57.py';assert sha(legacy_source)==plan['old_parser_source_sha256']
    # Pure function only. Its main(), old output sink and old trace are not invoked.
    from analyze_MDL_generation_v57 import correlate_trace
    legacy=correlate_trace(plan,trace)
    signature=lambda g:(g['pointer'],g['allocate_entry_tsc'],g['allocate_return_tsc'])
    owner_by_signature={signature(g):g for g in analysis['generations']}
    matches=[]
    for generation in legacy['generations']:
        s=signature(generation);other=owner_by_signature.get(s)
        matches.append(dict(signature=list(s),present=other is not None,
            same_identity_header=other is not None and generation['identity']==other['identity']and generation['header']==other['header']))
    assert all(r['present']and r['same_identity_header']for r in matches)
    reasons=Counter();birth=Counter();objects=Counter();apc_zero=Counter();examples=[];phase=0;events=0
    with trace.open(encoding='utf-8')as stream:
        for line in stream:
            event=json.loads(line)
            if event['type']=='block_start':phase=event['id'];continue
            if event['type']=='block':phase=0;continue
            if event['type']!='event':continue
            events+=1;d=event['owner_identity58'];reason=d['reason'];raw=d['raw'];mask=d['read_mask'];reasons[reason]+=1
            if reason==12:
                assert mask&0x3fff==0x3fff
                pb=raw[10]|raw[11]<<32;tb=raw[12]|raw[13]<<32
                kind='owner_birth_zero'if pb==0 else'thread_birth_before_owner'
                birth[(phase,kind,tb==0,raw[9])]+=1;objects[(raw[7],raw[9],pb,raw[0],raw[6],tb)]+=1
                if len(examples)<16:examples.append(dict(event=events,phase=phase,owner=raw[7],owner_PID=raw[9],owner_birth=pb,
                    KTHREAD=raw[0],TID=raw[6],thread_birth=tb,APC_process=raw[2],APC_PID=raw[4],reason=kind))
            elif reason==5:
                assert mask&31==31 and raw[4]==0
                apc_zero[(phase,raw[2],raw[0])]+=1
    scalar_keys=['target_events','allocate_invocations','completed_allocate_invocations','allocation_generations','free_invocations_completed','bad_identity_events']
    emit('MDL-owner/same-new-trace-legacy-owner-and-remaining-limits.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        trace_sha256=sha(trace),events=events,legacy_parser_sha256=sha(legacy_source),
        original_legacy_parser_only_pure_function_called=True,old_output_files_not_written=True,
        legacy_summary={k:legacy[k]for k in scalar_keys},owner_summary={k:analysis[k]for k in scalar_keys},
        legacy_generations_same_pointer_times_identity_header_in_owner=True,matched_legacy_generations=len(matches),
        additional_owner_generations=analysis['allocation_generations']-legacy['allocation_generations'],
        reasons=[dict(reason=k,events=v)for k,v in sorted(reasons.items())],
        birth_failure_classes=[dict(phase=k[0],kind=k[1],thread_birth_zero=k[2],owner_PID=k[3],events=v)for k,v in sorted(birth.items())],
        rejected_owner_thread_object_groups=[dict(owner=k[0],owner_PID=k[1],owner_birth=k[2],KTHREAD=k[3],TID=k[4],thread_birth=k[5],events=v)for k,v in objects.most_common()],
        APC_zero_PID_groups=[dict(phase=k[0],APC_process=k[1],KTHREAD=k[2],events=v)for k,v in apc_zero.most_common()],
        examples=examples,remaining_failures_not_automatically_qualified=True,
        reason5_later_fields_not_read_and_zero_raw_values_not_treated_as_observations=True,
        special_boot_scoped_system_identity_requires_independent_native_object_lifetime_binding=True,
        more_visible_allocations_without_joined_free_are_not_leak_proof=True,
        old_v57_events_and_26155_unknowns_unchanged=True,no_CPU_OS_or_accepted_query_replay=True,no_optimization_or_admission=True))
    print('Same new trace:legacy gens',legacy['allocation_generations'],'owner gens',analysis['allocation_generations'],
        'legacy free returns',legacy['free_invocations_completed'],'owner free returns',analysis['free_invocations_completed'],flush=True)
    print('Remaining birth failures',[(k,v)for k,v in birth.items()],'APC0 events',sum(apc_zero.values()),flush=True)


if __name__=='__main__':main()
