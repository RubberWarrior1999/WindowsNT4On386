"""Instantiate existing conditional domain evidence; no solver or CPU replay."""
from v57_common import *


def main():
    profile=OUT/'context-domain-profile386-r1-analysis.json';analysis=read(profile)
    probe_path=OUT/'context-domain-profile386-r1/entry-contexts.json';probe=read(probe_path)
    assert analysis['functional_workload_pass']and probe['hits']==201535
    assert probe['byte_mismatch']==probe['overflow']==0 and all(b['properties']==65535 for b in probe['buckets'])
    refs=['context-zero23/synchronous-initialization-contract.json','context-zero23/stronger-stack-domain.json',
        'context-zero23/domain-and-overwrite-composition.json','context-zero23/layout-consumer-composition.json',
        'NMI-observed-hidden-TR-binding.json','context-savedESP-domain-and-generic-negative.json']
    emit('context-zero23/observed-domain-composition.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        profile_analysis_sha256=sha(profile),profile_probe_sha256=sha(probe_path),qualified_new_observer_entries=201535,
        all_entry_predicates=dict(properties=65535,source_equals_helperSP_plus20=True,source_equals_entry_EBP=True,
            CPL0_IF0_DF0=True,SS_DS_ES_flat_valid=True,hardware_present_queried_translations=True,
            DWORD_aligned_entry_SP=True,stack_source_interval_no_linear_wrap=True,SavedESP_equals_source_plus32=True),
        supporting_hashes=[dict(path=n,sha256=sha(OUT/n))for n in refs],
        conditional_composition=[
            'For zero23 the prefix throughF2C59 is byte/PC identical. An original synchronous fault in this prefix follows the same instruction stream; successful prefix writes supply the existing page-coverage premise.',
            'For the observed aligned flat nonwrapping shape, the existing segment/operand and low12 physical-separation lemmas apply; with stable ordinary owned stack mappings, changed zeroing adds no new synchronous fault in initialization.',
            'Original source copies and suffix remain identical; all omitted local zeros are overwritten before common guard/MM consumers. At the documented common boundary the normal GPR/FLAGS/logical memory relation composes.',
            'ObservedIF0 and unchanged caller CLI protocol exclude ordinary maskable-IRQ thread preemption during the changed initialization; NMI/debug and actual recovery consumers remain separate.',
            'This instantiates observed shape premises only; it does not certify every unobserved caller, ownership/lifetime, device alias, candidate exceptional execution or actual NMI delivery.'
        ],
        not_a_transfer_to_ENTER20='Its first13bytes and earlier argument-read ordering differ; zero23 unchanged-prefix fault argument and TF evidence do not automatically apply.',
        SavedESP_optimization_status='All new observed entries satisfy the PUSHAD invariant, but arbitrary supplied contexts remain a preserved generic counterexample. No generic SavedESP-to-LEA binary emitted.',
        RF_TF_known_limitations_retained=True,no_new_R_stack_TSS_or_device_exception=True,
        no_admission_no_query_CPU_API_or_guest_replay=True))
    q=read(OUT/'context-domain-calibration/qualification.json');twin=next(r for r in q['jobs']if r['kind']=='twin')
    assert twin['passed']and twin['detail']['old_RAM_sha256']==twin['detail']['new_RAM_sha256']
    assert twin['detail']['PIT_tick_differences']==[0,0]
    emit('context-domain-calibration/whole-RAM-neutrality-supplement.json',dict(time_UTC=utcnow(),
        qualification_sha256=sha(OUT/'context-domain-calibration/qualification.json'),
        old_and_new_full32MiB_RAM_sha256=twin['detail']['old_RAM_sha256'],
        same_architectural_rows_model_cycles_and_PIT_ticks=True,
        old_reference_not_rerun=True,new_observer_only_qualified_in_this_fixture=True,
        no_host_wall_time_or_universal_architecture_certificate=True))
    print('Observed201535shape predicates compose with existing conditional zero23 lemmas; ENTER20/generic-context caveats retained. Full32MiB neutral twin RAM hash confirmed.',flush=True)


if __name__=='__main__':main()
