"""Actual cache predicate, selected scalar bodies, native branch outcomes and memory slow paths."""
from v55_common import *
from collections import defaultdict

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));steady=name.startswith('selected-route-steady')
    latest=steady or name.endswith('-r2')
    protocol_path=OUT/('steady-route-predeclared-r2.json' if steady and name.endswith('-r2') else 'steady-route-predeclared.json' if steady else 'branch-route-predeclared-r6.json' if latest else 'branch-route-predeclared-r5.json')
    target_path=OUT/('active-route-targets-r8.json' if latest else 'active-route-targets-r7.json')
    protocol=read(protocol_path)
    assert not LOCK.exists()and meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d
    cpu=meta['CPU'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    journal=folder/('V55B2.BIN' if steady and name.endswith('-r2') else 'V55BL.BIN' if steady else 'V55BR.BIN');raw=journal.read_bytes();assert len(raw)==2048 and sha(journal)==meta['journal_sha256']
    j=struct.unpack('<512I',raw);assert j[:3]==(0x55caba7a,0,0x55cad00d)and j[3]and j[4]and j[9:11]==(4950,100)
    assert ((j[6]-j[5])&0xffffffff)>=2900 and ((j[8]-j[7])&0xffffffff)>=2900
    if steady:
        requested=protocol.get('requested_idle_guest_ms',600000)
        assert j[14]==requested and ((j[6]-j[5])&0xffffffff)>=requested-1000 and ((j[13]-j[12])&0xffffffff)>=14900
    durations={9:((j[6]-j[5])&0xffffffff)/1000,10:((j[8]-j[7])&0xffffffff)/1000}
    if steady:durations[12]=((j[13]-j[12])&0xffffffff)/1000
    targets=read(target_path);assert sha(target_path)==protocol['target_sha256']
    byid={t['id']:t for t in targets['targets']};aggregate=read(folder/'route-aggregates.json')
    assert aggregate['overflow']==aggregate['negative_body']==0
    rows=[];keys=set();unclassified=[];transition_unattested=[]
    cache_phases={};totals=defaultdict(int);completions=defaultdict(int);faults=defaultdict(int)
    for b in aggregate['buckets']:
        key=(b['phase'],b['target'],b['cpl']);assert key not in keys;keys.add(key)
        assert b['target']in byid and b['attempts']==b['completed']+b['faults']
        assert len(b['cache_attempts'])==len(b['cache_completed'])==5
        t=byid[b['target']]
        if t['pc']==0x801f2b90:
            assert sum(b['cache_attempts'])==b['attempts']and sum(b['cache_completed'])==b['completed']
            phase=cache_phases.setdefault(b['phase'],dict(phase=b['phase'],attempts=[0]*5,completed=[0]*5))
            for k in range(5):
                assert b['cache_completed'][k]<=b['cache_attempts'][k]
                phase['attempts'][k]+=b['cache_attempts'][k];phase['completed'][k]+=b['cache_completed'][k]
        else:assert sum(b['cache_attempts'])==sum(b['cache_completed'])==0
        row=dict(**b,module=t['module'],RVA=t['RVA'],labels=t['labels'],kind=t['kind']);rows.append(row)
        row['whole_phase_entries_per_guest_second']=b['attempts']/durations[b['phase']] if b['phase']in durations and durations[b['phase']] else None
        for label in t['labels']:
            totals[label]+=b['attempts'];completions[label]+=b['completed'];faults[label]+=b['faults']
        if b['byte_mismatch']:
            item=dict(target=t,count=b['byte_mismatch'],phase=b['phase'],cpl=b['cpl'])
            if t.get('expected_resident_state')or t.get('expected_resident_restored_state'):
                transition_unattested.append(item)
            else:unclassified.append(item)
    assert cache_phases
    timing=read(OUT/'native-components/PIT-components386-r1-analysis.json');hot=next(c for c in timing['cells']if(c['case'],c['n'])==(0,4096))
    cold=next(c for c in timing['cells']if(c['case'],c['n'])==(2,4096));h=hot['median_saving_cycles'];penalty=cold['cold_penalty_cycles']
    cache=[]
    for phase in sorted(cache_phases):
        p=cache_phases[phase];counts=p['completed'];total=sum(counts);known=sum(counts[:4])
        cache.append(dict(**p,positive_fraction_of_all_completed=counts[1]/total if total else None,
            positive_fraction_of_readable_completed=counts[1]/known if known else None,
            component_only_potential_cycles=h*counts[1]-penalty*(counts[0]+counts[2]+counts[3]),
            unreadable_entries_not_valued=counts[4],
            component_model_not_measured_integrated_saving=True,
            actual_debug_negative_still_blocks_unconditional_admission=True))
    names=dict(low='Compare64-low-comparison',high='Compare64-high-comparison',success='Compare64-success-first-store',
        mismatch='Compare64-mismatch-reload',entry='Compare64-native-UP',ret='Compare64-native-return')
    b={k:totals[v]for k,v in names.items()};conserved=b['low']==b['success']+b['mismatch']and 0<=b['success']<=b['high']<=b['low']
    branch=dict(observations=b,count_conservation=conserved,
        source='Original selected native Compare64, all phase/CPL totals, each stage reported separately',
        data_frontier_faults={k:faults[v]for k,v in names.items()},
        entry_and_return_instructions_not_matched_individual_call_frames=True)
    if conserved and not any(branch['data_frontier_faults'].values()):
        lowmiss=b['low']-b['high'];highmiss=b['high']-b['success'];success=b['success']
        jcoef=lowmiss+highmiss-success;ncoef=highmiss-success
        branch.update(low_mismatch=lowmiss,high_mismatch=highmiss,successful=success,
            hypothetical_failure_fallthrough_control_delta=dict(unconditional_jump_saving_coefficient=jcoef,
                taken_minus_nontaken_Jcc_saving_coefficient=ncoef,
                expression='(low_mismatch+high_mismatch-success)*JMP_cost + (high_mismatch-success)*(Jcc_taken-Jcc_not_taken)',
                no_cycle_constants_assumed=True),
            decision='Do not build a failure-first layout: both coefficients are nonpositive'if jcoef<=0 and ncoef<=0 else
                'Frequency allows a bounded component layout study; no code emitted or admitted yet',
            material_component_study_justified=not(jcoef<=0 and ncoef<=0))
    else:branch.update(decision='No layout selection: unresolved count/fault boundary',material_component_study_justified=False)
    memory=dict(PrepareWrite_entries=totals['PrepareWrite-adaptation'],
        steady_return_frontier=totals['PrepareWrite-steady-return-frontier'],
        direct_native_MM_calls=totals['PrepareWrite-native-MM-call'],
        faultin_read_instructions=totals['PrepareWrite-faultin-read'],
        private_CAS_complete_fallback_worker_entries=totals['CAS-complete-fallback-worker'] if latest else totals['CAS-private-worker'],
        private_CAS_direct_native_MM_calls=totals['CAS-private-native-MM-call'],
        inherited_v25_activation_attempts=totals['inherited-v25-late-activation-entry'],
        inherited_v25_activation_publications=totals['inherited-v25-activation-state-publication'],
        direct_sites_only_not_transitive_MM_or_MDL_cost=True)
    native={name:dict(entries=totals[entry],return_instructions=totals[ret])for name,entry,ret in[
        ('SListPop','SListPop-native-UP','SListPop-native-return'),('SListPush','SListPush-native-UP','SListPush-native-return'),
        ('AddLarge','ExInterlockedAddLargeInteger','AddLarge-native-return'),('CPUdetector','CPU-detector-adaptation','CPU-detector-genuine386-return')]}
    scalar={name:dict(all_named_export_observations_across_modules=totals[name],selected_body_entries=totals[name+'-selected-compatible-body'],
        available_bypassed_prefix_entries=totals[name+'-available-bypassed-helper-entry'])for name in[
        'InterlockedIncrement','InterlockedDecrement','InterlockedExchange','InterlockedExchangeAdd','InterlockedCompareExchange']}
    # User and kernel export labels share names in totals; expose module-specific scalar export counts.
    for scalar_name,v in scalar.items():
        v['kernel_export_entries']=sum(r['attempts']for r in rows if r['module']=='ntoskrnl.exe'and scalar_name in r['labels'])
        v['user_export_entries']=sum(r['attempts']for r in rows if r['module']=='kernel32.dll'and scalar_name in r['labels'])
    ntdll={label:dict(attempts=totals[label],no_abort_completion=completions[label],faults=faults[label])for label in[
        'RtlEnter-native-LOCK-INC','RtlEnter-recursive-spin-field-native-LOCK-INC',
        'RtlLeave-final-native-LOCK-DEC','RtlLeave-recursive-native-LOCK-DEC',
        'RtlTryEnter-CMPXCHG-attempt','RtlEnter-spin-CMPXCHG-attempt']}
    fast=None
    if latest:
        labels=['CAS-actual-fast-entry','CAS-fast-commit-read','CAS-fast-success-write','CAS-fast-mismatch-write-old',
            'CAS-fast-return','CAS-fast-to-complete-fallback','CAS-public-native-QSI-body','CAS-complete-fallback-gate','CAS-complete-fallback-worker']
        fast={label:dict(attempts=totals[label],no_abort_completion=completions[label],faults=faults[label])for label in labels}
        fast['commit_count_conservation']=totals['CAS-fast-commit-read']==totals['CAS-fast-success-write']+totals['CAS-fast-mismatch-write-old']==totals['CAS-fast-return']
        fast['primary_entry_includes_public_QSI_classes']=True
        fast['no_per_call_context_pairing_or_global_atomicity_inferred']=True
    emit(name+'-predicate-analysis.json',dict(passed_journal_integrity=True,CPU=cpu,protocol_sha256=sha(protocol_path),
        journal_sha256=sha(journal),aggregate_sha256=sha(folder/'route-aggregates.json'),
        cache_classes=read(OUT/'predicate-observer-predeclared.json')['cache_classes'],cache_by_phase=cache,
        cache_component_source_sha256=sha(OUT/'native-components/PIT-components386-r1-analysis.json'),
        Compare64=branch,memory_assistance=memory,native_entry_return_frontiers=native,scalar_selection=scalar,NTDLL=ntdll,
        actual_private_CAS_fast=fast,phase_durations_guest_seconds=durations,
        harness_idle_not_proof_all_other_processes_idle=True,
        all_PC_phase_CPL_rows=rows,known_transition_possible_unattested_counts=transition_unattested,
        unclassified_mismatch_counts=unclassified,unattested_bytes_never_counted_as_positive_hits=True,
        same_PC_aliases_not_double_counted=True,export_plus_body_counts_not_summed_as_calls=True,
        CPU_cache_potential_not_an_integrated_or_admitted_saving=True,
        no_new_candidate_replacement_or_system_integration=True))
    for c in cache:print('Cache phase',c['phase'],c['completed'],'positive',c['positive_fraction_of_all_completed'],'potential component cycles',c['component_only_potential_cycles'],flush=True)
    print('Compare64',branch,flush=True);print('Memory paths',memory,flush=True);print('NTDLL',ntdll,flush=True)
    if latest:print('Actual private CAS fast and complete fallback',fast,flush=True)

if __name__=='__main__':main(sys.argv[1])
