from v57_common import *
from collections import Counter,defaultdict


def main():
    path=OUT/'MDL-generation386-r1-analysis.json';r=read(path);phases=[]
    for phase in [0,46,47,48,49]:
        alloc=[g for g in r['invocations']if g['phase']==phase];freed=[g for g in r['free_completed_frames']if g['phase']==phase]
        providers=Counter(x['label']for g in alloc for x in g['providers'])
        freeproviders=Counter(x['label']for g in freed for x in g['providers'])
        pop=Counter(bool(x['pointer'])for g in alloc for x in g['pop_observations'])
        phases.append(dict(phase=phase,identity_qualified_allocations=len(alloc),identity_qualified_free_completions=len(freed),
            allocation_provider_observations=dict(providers),native_pop_nonNULL=pop[True],native_pop_NULL=pop[False],
            free_provider_observations=dict(freeproviders)))
    providers=Counter(x['label']for g in r['invocations']for x in g['providers'])
    freeproviders=Counter(x['label']for g in r['free_completed_frames']for x in g['providers'])
    pop=Counter(bool(x['pointer'])for g in r['invocations']for x in g['pop_observations'])
    assert providers['allocate-after-pop']==pop[True]==375 and pop[False]==0
    assert providers['allocate-before-pool']==providers['allocate-after-pool']==64
    assert freeproviders['free-before-push']==freeproviders['native-push-return']==freeproviders['free-after-push']==336
    assert freeproviders['free-before-pool']==64
    raw_callbacks=[x for x in r['counts']if x['target']=='allocate-before-callback']
    assert sum(x['events']for x in raw_callbacks)==48
    emit('MDL-generation-selected-provider-summary.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),analysis_sha256=sha(path),
        phases=phases,identity_qualified_total_allocations=439,qualified_nonNULL_native_pop_returns=375,qualified_direct_pool_allocations=64,
        qualified_callback_entry_observations=providers['allocate-before-callback'],
        raw_callback_entry_counts=raw_callbacks,
        raw_callback_execution_not_claimed_absent=True,
        qualified_free_native_push_returns=336,qualified_free_pool_calls=64,
        header_Size_Flags_distribution=[dict(Size=k[0],Flags=k[1],generations=v)for k,v in sorted(Counter((g['header']['Size'],g['header']['Flags'])for g in r['generations']if g['header']).items())],
        remaining_observed_allocated_state=sum(g['state']=='OBSERVED_ALLOCATED'for g in r['generations']),
        incomplete_identity_coverage_means39states_not_a_leak_conclusion=True,
        common_after_callback_join_not_counted_as_callback_execution=True,
        source_provider_callbacks_original_but_this_is_not_full_provider_lifetime_or_linearization_certificate=True,
        no_PFN_array_extent_proved_from64byte_samples=True,
        no_guest_model_or_accepted_solver_replay=True))
    print('MDL selected providers:375qualified nonNULL pops,64pool allocations;336push frees,64pool frees;48rawcallback entries retained outside qualified join',flush=True)


if __name__=='__main__':main()
