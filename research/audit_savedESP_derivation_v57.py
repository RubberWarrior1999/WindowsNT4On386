"""Bounded caller invariant and retained generic-context counterexamples."""
from v57_common import *
from formal_guard_v57 import prove
import z3


def main():
    scan=read(OUT/'context-savedESP-prefix-scan.json');assert scan['prefix_count']==233 and not scan['overlap_savedESP12_15']and not scan['unknown_destination_writes']
    ctx=z3.BitVec('SavedESPContext57',32);saved=z3.BitVec('SavedESPImage57',32)
    q=prove('SavedESP57-derived-address-under-PUSHAD-frame',saved==ctx+32,saved+4!=ctx+36);assert q['accepted']
    negative=prove('SavedESP57-unrestricted-context-negative',z3.BoolVal(True),saved+4!=ctx+36);assert negative['status']=='COUNTEREXAMPLE'
    probes=read(OUT/'context-profile386-r1/entry-contexts.json');samples=[]
    for b in probes['buckets']:
        e=b['first_example'];samples.append(dict(phase=b['phase'],return_PC=b['return_PC'],context=e[6],saved_ESP=e[12],equal=e[12]==((e[6]+32)&0xffffffff),bucket_hits=b['hits']))
    assert len(samples)==99 and all(x['equal']for x in samples)
    controls=read(OUT/'prefix-TF386-r1-analysis.json');counterexamples=[]
    for c in controls['cases']:
        if c['debug']:continue
        assert c['passed'];original=c['context_words'][0x74//4];shortcut=(c['source']+36)&0xffffffff;assert original!=shortcut
        counterexamples.append(dict(case=c['case'],source_context=c['source'],saved_ESP_image=c['seed'],observed_original_field74=original,hypothetical_LEA_field74=shortcut))
    emit('context-savedESP-domain-and-generic-negative.json',dict(time_UTC=utcnow(),conditional_identity=q,unrestricted_negative=negative,
        caller_prefix_scan_sha256=sha(OUT/'context-savedESP-prefix-scan.json'),known_prefixes233=True,
        PUSHAD_layout='After PUSHFD then PUSHAD, context=entrySP-36 and savedESP at context+12 equals entrySP-4=context+32. Balanced CALLnext and argument pushes stay below context; only explicit write found is at context+28.',
        normal_context_ownership_and_no_external_frame_edit_still_required=True,
        current_NT4_first_examples99=samples,first_example_agreement_not_per_hit_capture_of_this_new_predicate=True,
        generic_context_counterexamples_from8already_passed_controls=counterexamples,
        controls_reused_sha256=sha(OUT/'prefix-TF386-r1-analysis.json'),no_old_CPU_case_or_solver_query_replay=True,
        idea='Replace MOV EAX,[ESI+12];ADD EAX,4 with LEA EAX,[ESI+36] only for a separately verified standard saved-frame domain',
        arithmetic_FLAGS_of_original_ADD_not_preserved_at_that_intermediate_point=True,
        full_function_first_guard_CMP_would_need_explicit_common_boundary_proof=True,
        public_helper_custom_context_semantics_not_silently_restricted=True,
        no_binary_candidate_or_PIT_built=True,
        decision='NOT_A_TRANSPARENT_GENERIC_HELPER_REPLACEMENT; retain only as bounded specialization research',
        separate_optional_entry_or_verified_domain_selection_cost_and_full_consumer_continuity_unclosed=True,
        no_timing_or_kernel_admission_claim=True))
    print('SavedESP:233prefixes preserve standard image,99first examples agree; conditional identity true,8sealed generic-context controls refute unconditional LEA shortcut. No variant/PIT built.',flush=True)


if __name__=='__main__':main()
