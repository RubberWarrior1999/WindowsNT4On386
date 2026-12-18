"""Current evidence index: read only sealed results; no hypothesis re-execution."""
from v57_common import *


def main():
    facts={}
    for label,name in [('paint','paint-regression386-r1-analysis.json'),('contexts','context-profile386-r1-caller-resolution.json'),('TF','prefix-TF386-r2-analysis.json'),
        ('PFN_compact_whole','full-service-PIT/measurement/r1-analysis.json'),('zero20','context-zero20-PIT/measurement/r1-analysis.json'),('zero23','context-zero23-PIT/measurement/r1-analysis.json'),
        ('AddLarge_POP','AddLarge-pop-PIT/measurement/r1-analysis.json'),('PFN_same_size','PFN-same-size-PIT/measurement/r1-analysis.json'),('MDL_generation','MDL-generation386-r1-analysis.json'),
        ('ENTER20','context-enter20-PIT/measurement/r1-analysis.json'),('AddLarge_same_size','AddLarge-same-size-PIT/measurement/r1-analysis.json'),('AddLarge_POP_DB','AddLarge-pop-DB/r1-analysis.json'),('domain_profile','context-domain-profile386-r1-analysis.json')]:
        p=OUT/name
        if not p.exists():facts[label]=dict(status='NO_CLOSED_RESULT',path=name);continue
        r=read(p);row=dict(status='CLOSED_RESULT',path=name,sha256=sha(p))
        if 'cells'in r:row.update(samples=len(r['all_rows']),cells=[{k:c[k]for k in ['case','case_name','n','median_saving_cycles','bootstrap95','AA_BB_p95','gates','whole_service_fixture_saving_gate_passed']}for c in r['cells']],scope=r['scope'])
        elif label=='TF':row.update(passed=r['passed'],events=sum(c['event_count']for c in r['cases']),pairs=r['pairs'],scope='Own NT4 CPL3 prefix134bytes; no full kernel helper/KD/NMI certificate')
        elif label=='contexts':row.update(helper_entries=sum(r['dynamic_entries_by_module'].values()),module_entries=r['dynamic_entries_by_module'],phase_entries=r['dynamic_entries_by_phase'],properties=r['property_distribution'],all_observed_callers_classified=r['all_current_observed_callers_classified'])
        elif label=='MDL_generation':row.update(functional_pass=r['functional_workload_pass'],events=r['target_events'],generations=r['allocation_generations'],free_completions=r['free_invocations_completed'],cap=r['event_cap_reached_or_ambiguous'],header_failures=len(r['header_failures']),bad_identity_events=r['bad_identity_events'],reuse_classes=r['repeat_pointer_classes'],scope='Observed invocations/generations; provider linearization and complete ownership not automatically certified')
        elif label=='domain_profile':row.update(functional_pass=r['functional_workload_pass'],entries=r['observed_helper_entries'],phase_entries=r['entries_by_phase'],predicate_entries=r['preliminary_required_property_entries_by_phase'],predicate_mask=r['preliminary_property_mask'],cache_classes=r['actual_cached_segment_classes'],scope='New observed per-hit predicates/cachedTR, not retroactively applied to older profile and not NMI delivery')
        elif label=='AddLarge_POP_DB':row.update(passed=r['passed'],cases=len(r['rows']),scope='New candidate-only ROM datawatch controls/edit, accepted original cases reused by hash; not NT4 KD')
        facts[label]=row
    states=[]
    for p in OUT.glob('*-resource-wait*.json'):
        r=read(p)
        if r['state']in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']:states.append(dict(path=p.name,**r))
    choices=[ROOT/'performance-v56/CAS-window386-r1-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json'));latest=max(choices,key=lambda p:p.stat().st_mtime_ns)
    extras=['PFN-same-size/compositional-normal-relation.json','PFN-same-size/external-data/summary.json','PFN-same-size/consumer-layout-and-public-path.json',
        'AddLarge-pop/compositional-normal-relation.json','AddLarge-pop/IRQ-live-frame-contract.json','AddLarge-same-size/compositional-manifest.json',
        'MDL/lookaside-interleaving-byte-result.json','MDL/lookaside-interleaving-valid-header-lift.json','MDL/generation-parser-qualification.json',
        'NMI-taskgate-incoming-context-and-port-consumers.json','native-syscall-entry-binding.json','context-zero20/import-consumers/nonPE-classification.json',
        'context-zero23/layout-consumer-composition.json','context-zero23/stronger-stack-domain.json','future-versioned-observer-mapping.json',
        'context-enter20/domain-and-overwrite-composition.json','context-enter20/native-final-frame-audit.json','MDL-generation-identity-coverage-supplement.json',
        'GUI-active-route-frequency.json','GUI-private-CAS-path-accounting.json','complete-native-route-three-capture-binding.json','context-domain-calibration/qualification.json',
        'context-zero23/observed-domain-composition.json','NMI-observed-hidden-TR-binding.json','MDL-generation-selected-provider-summary.json',
        'context-domain-profile386-r1-caller-resolution.json','new-native-candidate-resident-byte-bindings.json','context-enter20/PE-debug-metadata-consumer-scope.json']
    session=read(OUT/'session.json')
    mutable('report-evidence-current.json',dict(time_UTC=utcnow(),session=session,final_timebox_report=session['status']=='COMPLETE_TIMEBOX',facts=facts,
        active_coordinators=states,latest_WORK_checkpoint=str(latest.relative_to(ROOT)),latest_WORK_checkpoint_sha256=sha(latest),
        other_evidence=[dict(path=name,sha256=sha(OUT/name))for name in extras if(OUT/name).exists()],
        actual_PE_bytes_reclaimed=0,new_optimizations_admitted=0,new_system_optimizations_integrated=0,new_ISOs_created=0,
        integrated_OS_speedup_not_measured=True,physical_silicon_not_tested=True,Strict_Performance_R53_and_ISOv25_unchanged=True,
        prior_results_and_controls_reused_by_hash_not_replayed_except_new_technically_justified_comparisons=True,
        no_active_unsealed_guest_RAM_or_partial_timing_result_read=True))
    print('Evidence index refreshed from closed results:',[(k,v['status'])for k,v in facts.items()],'active',[(r['path'],r['state'])for r in states],flush=True)


if __name__=='__main__':main()
