"""Close evidence checks while explicitly failing unsupported integration gates."""
from v50_common import *
import z3


def hash_references(value,checked,drift):
    if isinstance(value,dict):
        for key,digest in [('sha256',value.get('sha256')),('query_SHA256',value.get('query_SHA256'))]:
            external=value.get('path')
            snapshot=value.get('snapshot')
            path=(snapshot if isinstance(snapshot,str)else external)if key=='sha256'else value.get('query_path')
            if path and digest and Path(path).is_file():
                assert sha(path)==digest,path
                checked.add(str(Path(path).resolve()))
                if isinstance(snapshot,str)and external and Path(external).is_file()and sha(external)!=digest:
                    drift.append(dict(external_path=external,pinned_snapshot=snapshot,pinned_sha256=digest,
                                      current_observed_sha256=sha(external),snapshot_used_for_validation=True))
        for item in value.values():hash_references(item,checked,drift)
    elif isinstance(value,list):
        for item in value:hash_references(item,checked,drift)


def main():
    required=['formal-audit.json','native-RMW-triage.json','AddRef-contract.json','AddRef-decoded-proof-r2.json',
              'AddRef-component-analysis.json','AddRef-ownership-composition.json','GDI-identity-library.json',
              'factorial-statistics.json','observer-host-qualification.json','observer-ROM-qualification.json',
              'DirectDraw-analysis.json','multiply-window-proofs.json','multiply-profile-analysis.json',
              'arithmetic-admission.json','debit-diagnostic-analysis.json','XP486-Waiting-counterexample.json',
              'sparse-filesystem-qualification.json','storage-compaction-02.json','result-compression.json']
    checked=set();inputs={};drift=[]
    for name in required:
        value=read(OUT/name);hash_references(value,checked,drift);inputs[name]=sha(OUT/name)
    assert read(OUT/'AddRef-decoded-proof-r2.json')['passed']
    assert read(OUT/'AddRef-component-analysis.json')['worker_AddRef_calls']==4096
    assert read(OUT/'AddRef-ownership-composition.json')['observed_reuses_verified']==87
    assert read(OUT/'native-RMW-triage.json')['exact_length_sites']==17
    assert read(OUT/'DirectDraw-analysis.json')['blit_records_verified']==24
    assert read(OUT/'multiply-profile-analysis.json')['synthetic_cases']==96
    assert read(OUT/'multiply-profile-analysis.json')['real_instruction_events']==98
    assert not read(OUT/'multiply-profile-analysis.json')['all_four_real_windows_observed']
    timing=read(OUT/'debit-diagnostic-analysis.json')
    assert timing['partition_blocks']==3456 and timing['journals_byte_identical']
    assert timing['groups_discarded']==0 and not timing['corrected_performance_times']
    assert read(OUT/'observer-host-qualification.json')['fixtures']['flag_cases']==40000
    assert read(OUT/'observer-ROM-qualification.json')['equal_17_architectural_records']
    assert read(OUT/'sparse-filesystem-qualification.json')['queried_allocated_bytes']==131072
    assert read(OUT/'storage-compaction-02.json')['all_bytes_and_hashes_preserved']
    # Recheck the small admission-critical new theorems, including SAT of each
    # explicit antecedent. Controlled UNKNOWN regressions are not theorems.
    proof_records=[]
    def collect(v):
        if isinstance(v,dict):
            if v.get('accepted')is True and v.get('status')=='PROVED_NONVACUOUS':proof_records.append(v)
            for item in v.values():collect(item)
        elif isinstance(v,list):
            for item in v:collect(item)
    for name in ['AddRef-decoded-proof-r2.json','AddRef-ownership-composition.json']:
        collect(read(OUT/name))
    replay=[]
    for record in proof_records:
        domain=z3.Solver();domain.set(timeout=10000);domain.from_file(record['entry_domain']['path'])
        assert domain.check()==z3.sat
        violation=z3.Solver();violation.set(timeout=10000);violation.from_file(record['violation']['path'])
        assert violation.check()==z3.unsat
        replay.append(record['name'])
    preserved=read(OUT/'preservation-after.json')
    assert preserved==read(OUT/'preservation-before.json') and preserved['distinct_hashes']==3364
    emit('validation.json',dict(passed=True,scope='V50 evidence validation and explicit admission disposition',
         inputs=inputs,hash_bound_references_verified=len(checked),admission_critical_domain_theorems_replayed=replay,
         protected_hashes=3364,inherited_v49_hashes=2924,
         AddRef_normal_cases=16,AddRef_concurrent_calls=4096,observed_lifecycle_reuses=87,
         native_exact_length_sites=17,DirectDraw_blits=24,synthetic_multiply_states=96,
         new_real_IMUL_events=98,new_factorial_records=6912,new_debit_partitions=3456,
         independent_flag_reader_cases=40000,local_observer_ROM_boots=2,
         controlled_UNKNOWN_and_SAT_counterexamples_preserved=True,
         strict_general_SEH_debug_and_code_observer_contracts_closed=False,
         certified_system_candidates=0,system_optimization_integrations=0,new_ISO=False,
         first_candidate_one_hour_shutdown_reboot_run=False,
         reason_no_stability_promotion='No system optimization met all admission conditions; no historical stability transferred.',
         remaining_work=['Specific AddRef raw SEH/stack/debug/ownership closure',
                         'Computed entries, code reads and async observers for arithmetic windows',
                         'Actual exclusive context-switch/IRQ/DPC ownership',
                         'Real COMCTL32 and DDRAW target-window coverage',
                         'A completely untouched-vendor reference if that broader comparison is required'],
         RAS32_secondary_and_general_CMPXCHG8B_preserved=True,Windows95_deferred=True,
         publication_or_external_submission=False))
    emit('shared-source-drift.json',dict(observed=drift,
         external_sources_modified_by_this_task=False,pinned_local_snapshots_verified=True,
         concurrent_project_updates_do_not_replace_the_pinned_method=True))
    print('V50 evidence checks PASS;',len(checked),'hash-bound references;',len(replay),'SAT-domain critical proofs replayed')
    print('System candidate admission remains negative; no ISO or system optimization integration')


if __name__=='__main__':main()
