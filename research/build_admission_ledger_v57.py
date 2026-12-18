"""Separate closed scoped obligations from pending system admission."""
from v57_common import *


def main():
    evidence=read(OUT/'report-evidence-current.json');final=len(sys.argv)>1 and sys.argv[1]=='final'
    if final:
        assert not experiment_window_open()and not LOCK.exists()
        for p in OUT.glob('*-resource-wait*.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    common_open=['Actual full candidate NT4 kernel/API exceptional and asynchronous necessary-consumer recovery within an explicit deployment domain',
        'Ownership/lifetime and supported-provider composition beyond finite successful observations',
        'Private system modification then stability/concurrency/native shutdown/reboot/persistence, only after the applicable admission gates',
        'Final executable-image manifest, integrity and necessary code-consumer closure for that modification']
    definitions=[
        ('PrepareWrite zero23','zero23','context-zero23/predeclared.json',529,529,
         ['Normal full helper/source/128byte context relation under owned source-frame domain',
          '256 new helper pairs and320 new selected scalar pairs',
          'Same24byte window and identical suffix/CALL PCs/late-hook layout',
          'Conditional synchronous no-new-fault stack-page/segment domain',
          'Actual original NT4 CPL3 prefix single-step continuity584events,77versus69steps',
          'New reference cohort201535per-hit alignment/no-wrap/SavedESP/cache predicates, not a universal lifetime proof'],
         ['CPL3 prefix TF evidence does not itself certify complete CPL0 helper/KD/NMI',
          'Datawatch intervention negatives retained; identical step counts are not required']),
        ('PrepareWrite ENTER20','ENTER20','context-enter20/predeclared.json',529,529,
         ['256new helper pairs and320new selected scalar pairs, all GPR/FLAGS/full private stack/target/page metadata',
          'ENTER0 normal frame and common-ADD flag-definition composition, old overwrite laws reused without replay',
          'Original CALLnext PC/return spill and full suffix retained',
          'Closed native RAM128byte context/36byte source/529byte candidate exact'],
         ['ENTER stack-limit/fault behavior and actual candidate continuation',
          'Earlier argument read exceptional/debug frontier',
          'Actual TF/KD/NMI evidence must be obtained for this representation; zero23 certificate not transferred',
          'Version helper entry signatures and necessary observers; first13bytes differ']),
        ('Private PFN same-size','PFN_same_size','PFN-same-size/predeclared.json',346,346,
         ['Normal guard/tail physical-alias composition',
          'Five feasible arbitrary-read observation-stream proofs and20infeasible pairs',
          'Same data-event PCs/addresses/kinds/widths and public/native QSI path bytes',
          'Subtraction and remaining suffix PCs retain original addresses'],
         ['Arbitrary data-stream theorem does not cover observers of transient registers, hardware faults or MMIO',
          'Original IF0/UP guards and memory-provider ownership remain necessary']),
        ('AddLarge POP compact','AddLarge_POP','AddLarge-pop/predeclared.json',49,43,
         ['Exact37byte prefix including original CLI/shared updates/POPFD',
          'Full normal8GPR/FLAGS/extensional RAM relation with stable arbitrary physical aliases',
          'Four matched arbitrary-read stream events',
          '128new IF0 pairs and16new IF1 pairs',
          'Four conditional IRQ live-frame lemmas; consumed local read before slot release',
          'Two candidate-only native ROM datawatch cases match accepted original control/edit'],
         ['Actual NT4 fault/KD/NMI consumers and interruption/resumption composition',
          'Intermediate ESP at second read differs by4; four exact restart frontiers documented',
          'No arbitrary dead-stack memory added to representation R']),
        ('AddLarge POP same-size','AddLarge_same_size','AddLarge-same-size/compositional-manifest.json',49,49,
         ['Instruction/data-operation isomorphism to compact43, two disp32 encodings only',
          'Both argument reads, original SUB-derived flags, CLI and protected target updates retained',
          'Original RET16 PC and adjacent MP entry preserved',
          'Own new8row native qualification and384row measurement'],
         ['Operation-stream relation is not a transfer of all exceptional/debug consumers',
          'Do not infer equal interrupt-disabled cycle latency from equal protected data operations',
          'Full NT4 recovery and lifetime remain open'])]
    candidates=[]
    for name,label,manifest,original,alternative,closed,extra in definitions:
        fact=evidence['facts'][label]
        candidates.append(dict(candidate=name,manifest=manifest,manifest_sha256=sha(OUT/manifest),
            original_bytes=original,experimental_candidate_bytes=alternative,actual_PE_bytes_reclaimed=0,
            closed_scoped_obligations=closed,open_system_obligations=extra+common_open,
            measured_closed_fact=fact,benefit_is_model_fixture_not_global_OS=True,
            arithmetic_flags_promised_boundaries_preserved_in_scoped_normal_evidence=True,
            identical_Microsoft_debug_step_count_not_an_admission_condition=True,
            new_observed_domain_predicates_not_universal_proof=True,
            admitted=False,integrated=False))
    ledger=dict(time_UTC=utcnow(),final_admission_inventory=final,
        Performance_R53_unchanged=True,Strict_unchanged=True,ISOv25_unchanged=True,
        eligible_binary_optimization_set=[],new_admitted=0,new_integrated=0,new_ISOs=0,
        actual_PE_bytes_reclaimed=0,actual_integrated_OS_speedup_not_measured=True,
        candidates=candidates,
        rejected_or_deferred=['Unconditional SavedESP-to-LEA on arbitrary supplied contexts: preserved generic counterexample',
            'Compare64 high-mismatch reload optimization:0observed affected branches in source cohort',
            'Old AddLarge eliminated-pointer-reload variant: native debugger argument-edit negative preserved',
            'SList stack-copy scratch variant:v55negative/no benefit reused, not rebuilt',
            'Original zero20 growth540bytes collides with current layout; no PE emitted',
            'Narrowing lookaside counter from advertised maximum:two-context original-path maximum is not rigid'],
        representation_R_not_expanded_to_stack_TSS_or_devices_without_specific_justification=True,
        negative_inconclusive_unknown_and_failed_instrumentation_results_preserved=True,
        no_cold_native_success_stub_or_integrity_bypass=True,
        Windows2000_XP386_principles_only_no_binary_structure_or_certificate_transfer=True)
    if final:emit('admission-ledger-final.json',ledger)
    else:mutable('admission-ledger-current.json',ledger)
    print('Admission ledger:',len(candidates),'positive scoped candidates,0admitted,0integrated; actual open obligations retained; final=',final,flush=True)


if __name__=='__main__':main()
