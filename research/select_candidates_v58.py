"""Exact multiple-choice selection with cohort-specific, conditional objectives."""
from v58_common import *
from itertools import product


def measurement(path):
    d=read(path);assert d['passed_integrity']
    cells=d['cells'];assert all(c['whole_service_fixture_saving_gate_passed']for c in cells)
    return dict(path=str(path.relative_to(ROOT)),sha256=sha(path),samples=len(d['all_rows']),
        per_call_cycle_envelope=[min(c['bootstrap95'][0]for c in cells),max(c['bootstrap95'][1]for c in cells)],
        per_cell_results=[dict(n=c['n'],median=c['median_saving_cycles'],interval=c['bootstrap95'])for c in cells],
        envelope_is_not_a_joint_confidence_interval=True,scope=d['scope'])


def main():
    ledger_path=PARENT/'admission-ledger-final.json';ledger=read(ledger_path)
    routes=read(PARENT/'active-route-origin-frequency-catalog.json')
    gui_path=PARENT/'GUI-active-route-frequency.json';gui=read(gui_path)
    counts={r['name']:r['frontiers'][0]['attempts']for r in routes['catalog']}
    candidates=[]
    properties={
        'PrepareWrite zero23':('prepare','context-zero23/candidate-helper.bin','performance-v56/context-LEA/resident-helper-original.bin',True,True),
        'PrepareWrite ENTER20':('prepare','context-enter20/candidate-helper.bin','performance-v56/context-LEA/resident-helper-original.bin',False,True),
        'Private PFN same-size':('pfn','PFN-same-size/candidate.bin','performance-v56/full-service/original.bin',True,True),
        'AddLarge POP compact':('addlarge','AddLarge-pop/candidate.bin','performance-v57/AddLarge-pop/original.bin',True,False),
        'AddLarge POP same-size':('addlarge','AddLarge-same-size/candidate.bin','performance-v57/AddLarge-pop/original.bin',True,True)}
    for old in ledger['candidates']:
        name=old['candidate'];family,rel,original_rel,prologue,ret=properties[name]
        candidate=PARENT/rel;assert candidate.exists()
        fact=old['measured_closed_fact'];path=PARENT/fact['path'];assert sha(path)==fact['sha256']
        original=ROOT/original_rel
        if not original.exists()and family=='pfn':
            # PFN original is the exact protected resident range, not a guessed filename.
            raw=pe((REF/'sources/ntoskrnl.exe').read_bytes()).get_data(0xfa080,346)
            original_bytes=raw;original_source='protected reference RVA0xFA080 length346'
        else:original_bytes=original.read_bytes();original_source=str(original.relative_to(ROOT))
        body=candidate.read_bytes();assert len(body)==old['experimental_candidate_bytes']
        assert len(body)<=len(original_bytes)
        padded=body+original_bytes[len(body):]
        differences=[n for n,(a,b)in enumerate(zip(original_bytes,padded))if a!=b]
        candidates.append(dict(name=name,family=family,body_bytes=len(body),reference_body_bytes=len(original_bytes),
            compact_body_bytes=len(original_bytes)-len(body),actual_PE_bytes_reclaimed=0,image_growth_bytes=0,
            code_bytes_different_in_existing_slot=len(differences),original_source=original_source,
            original_body_sha256=hashlib.sha256(original_bytes).hexdigest(),candidate_body_sha256=sha(candidate),
            original_entry_prologue_retained=prologue,original_common_RET_PC_retained=ret,
            measured=measurement(path),admitted=False,integrated=False,
            outstanding_system_gates=old['open_system_obligations'],
            v58_new_scoped_evidence_does_not_automatically_remove_system_gates=True))
    cohorts=[dict(name='v55 selected-route-steady386-r2',counts=dict(prepare=counts['PrepareWrite'],addlarge=counts['AddLargeInteger'],pfn=None),
        counts_source='performance-v57/active-route-origin-frequency-catalog.json',duration_seconds=None,
        interpretation='Selected steady cohort only; PFN execution count not identified from its parent-service entry.'),
        dict(name='v57 paint-regression386-r1 phases32-34',counts=dict(prepare=gui['PrepareWrite_GUI_entries'],
            addlarge=gui['AddLarge_entries_in_three_GUI_phases'],pfn=gui['private_PFN_window_entries_in_three_GUI_phases']),
        counts_source=str(gui_path.relative_to(ROOT)),duration_seconds=gui['PrepareWrite_GUI_total_model_seconds'],
        interpretation='All VM threads during three labelled GUI intervals; not just the painting thread or global workload.')]
    families=['prepare','addlarge','pfn'];choices={f:[None]+[c for c in candidates if c['family']==f]for f in families}
    assignments=[]
    for values in product(*(choices[f]for f in families)):
        chosen=[v for v in values if v is not None]
        assignments.append(dict(id=len(assignments),chosen=[c['name']for c in chosen],
            changed_code_bytes=sum(c['code_bytes_different_in_existing_slot']for c in chosen),
            compact_body_bytes=sum(c['compact_body_bytes']for c in chosen),actual_PE_bytes_reclaimed=0,image_growth_bytes=0,
            all_entry_prologues_retained=all(c['original_entry_prologue_retained']for c in chosen),
            all_common_RET_PCs_retained=all(c['original_common_RET_PC_retained']for c in chosen),
            publication_feasible=all(c['admitted']for c in chosen)))
    results=[]
    for cohort in cohorts:
        scores=[]
        for assignment in assignments:
            chosen=[c for c in candidates if c['name']in assignment['chosen']]
            unknown=[c['name']for c in chosen if cohort['counts'][c['family']]is None]
            envelope=[sum(cohort['counts'][c['family']]*c['measured']['per_call_cycle_envelope'][k]
                for c in chosen if cohort['counts'][c['family']]is not None)for k in [0,1]]
            scores.append(dict(**assignment,known_count_cycle_proxy=envelope,unscored_candidates=unknown,
                complete_cycle_objective=not unknown))
        feasible=[r for r in scores if r['complete_cycle_objective']]
        # Robust dominance: an alternative's lower bound must exceed the other's
        # upper bound; changed bytes are a transparent cost axis, not risk weights.
        frontier=[]
        for row in feasible:
            dominated=any(other['id']!=row['id']and other['known_count_cycle_proxy'][0]>=row['known_count_cycle_proxy'][1]
                and other['changed_code_bytes']<=row['changed_code_bytes']
                and(other['known_count_cycle_proxy'][0]>row['known_count_cycle_proxy'][1]or other['changed_code_bytes']<row['changed_code_bytes'])for other in feasible)
            if not dominated:frontier.append(row['id'])
        sensitivity=[]
        for code_budget in sorted(set(r['changed_code_bytes']for r in feasible)):
            for keep_prologue,keep_RET in [(False,False),(True,False),(True,True)]:
                domain=[r for r in feasible if r['changed_code_bytes']<=code_budget
                    and(not keep_prologue or r['all_entry_prologues_retained'])and(not keep_RET or r['all_common_RET_PCs_retained'])]
                best=max(r['known_count_cycle_proxy'][0]for r in domain)
                winners=[r['id']for r in domain if r['known_count_cycle_proxy'][0]==best]
                sensitivity.append(dict(max_different_code_bytes=code_budget,require_original_prologue=keep_prologue,
                    require_original_RET_PC=keep_RET,conditional_maximin_assignments=winners,lower_cycle_proxy=best))
        results.append(dict(cohort=cohort,assignments=scores,robust_Pareto_assignment_ids=frontier,
            sensitivity=sensitivity,publication_feasible_assignment_ids=[r['id']for r in scores if r['publication_feasible']]))
    assert len(assignments)==18
    assert all(r['publication_feasible_assignment_ids']==[0]for r in results)
    emit('selection/multiple-choice-Pareto-and-sensitivity.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        method='Exact enumeration of18 binary multiple-choice assignments, equivalent to this small 0/1 selection problem; robust interval Pareto and budget/policy sensitivity.',
        ILP_constraints=['Each candidate variable is binary.','Sum of variants in each mutually exclusive family <=1.',
            'Publication x_i<=admitted_i.','Optional sum different_code_bytes_i*x_i<=explicit byte budget.',
            'Optional prologue/RET policy excludes variants that change that feature.'],
        candidates=candidates,cohorts=results,eligible_binary_optimization_set=[],
        publication_optimum='Original only; no candidate currently passes all applicable system gates.',
        scalar_weights_or_global_frequencies_invented=False,mutually_exclusive_alternatives_not_summed=True,
        no_export_body_RET_frontier_double_counting=True,no_inclusive_parent_PFN_count_substitution=True,
        code_byte_metric_is_actual_slot_difference_not_a_numeric_compatibility_risk_score=True,
        data_and_guest_memory_growth_zero_for_these_in_place_hypotheses=True,
        proxy_limits=['Component PIT envelopes apply only to their measured domains; cohort products are conditional prioritization estimates, not measured OS savings.',
            'Interval envelopes are not simultaneous confidence bounds.',
            'Cross-patch cache, branch alignment, concurrency and API effects remain unmeasured.',
            'No common duration is invented for the v55 total.',
            'Compact body bytes are never reported as PE bytes reclaimed.'],
        unknown_options=[dict(name='Compare64 regalloc47',reason='New proof-qualified candidate, segment and timing/native recovery obligations open; no cycle coefficient assigned.'),
            dict(name='PFN compact340',reason='Retained separate alternative; this first selection uses the preferred346byte layout and does not infer compact metrics from it.')],
        sources=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p))for p in [ledger_path,PARENT/'active-route-origin-frequency-catalog.json',gui_path]],
        no_CPU_OS_or_accepted_query_replay=True,no_patch_or_admission=True))
    print('Exact18-choice selection;2cohorts;publication feasible original only; conditional Pareto/sensitivity saved',flush=True)


if __name__=='__main__':main()
