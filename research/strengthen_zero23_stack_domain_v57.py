"""Remove address-range assumption for page coverage; retain segmentation scope."""
from v57_common import *
from formal_guard_v57 import prove
import z3


def main():
    sp=z3.BitVec('Zero23AnySP57',32);i=z3.BitVec('Zero23Byte57',32);j=z3.BitVec('Zero23SourceByte57',32);page=lambda a:z3.LShR(a,12);rows=[]
    coverage=prove('Zero23-57-any32bitSP-page-coverage',z3.ULT(i,128),z3.And(page(sp-148+i)!=page(sp-180),page(sp-148+i)!=page(sp-1)));assert coverage['accepted'];rows.append(coverage)
    aligned=z3.And(sp&3==0,z3.ULT(i,32));ea=sp-148+4*i
    bound=prove('Zero23-57-DWORDaligned-context-no-operand-segment-end-wrap',aligned,z3.Or(ea&3!=0,z3.UGT(ea,0xfffffffc)));assert bound['accepted'];rows.append(bound)
    source=prove('Zero23-57-anySP-physical-source-context-distinct-low12',z3.And(z3.ULT(i,128),z3.ULT(j,36)),((sp-148+i)&4095)==((sp+20+j)&4095));assert source['accepted'];rows.append(source)
    arguments=prove('Zero23-57-anySP-physical-argument-context-distinct-low12',z3.And(z3.ULT(i,128),z3.ULT(j,8)),((sp-148+i)&4095)==((sp+8+j)&4095));assert arguments['accepted'];rows.append(arguments)
    emit('context-zero23/stronger-stack-domain.json',dict(time_UTC=utcnow(),proofs=rows,
        actual_query_names_are_new_strengthenings_not_accepted_query_replay=True,
        all32bit_SP_including_modular_address_wrap_covered_for_page_and_physical_separation_lemmas=True,
        no_injectivity_of_physical_page_mapping_assumed_low12_preserved=True,
        paging_coverage_alone_not_segment_operand_validity=True,
        aligned_SP_alternative_domain='DWORD-aligned stack and flat readable/writable SS/DS/ES with full32bit limits; every DWORD context/argument/source operation remains within segment bounds. Stable pages and successful prior writes still required.',
        unaligned_SP_near_segment_end_not_silently_certified=True,
        broadening_math_does_not_claim_all_actual_NT4_stacks_observed_aligned_per_hit=True,
        existing_current_probe_has_first_examples_not_per_hit_SP_bounds_or_alignment_distribution=True,
        no_current_scope_or_admission_relaxed=True,old_synchronous_contract_preserved_sha256=sha(OUT/'context-zero23/synchronous-initialization-contract.json'),
        unchanged_continuation_and_CODE_page_lemmas_reused_not_replayed=True,
        fixed_code_separate_from_data_no_unified_code_alias_fault_debug_NMI_lifetime_certificate=True,
        no_CPU_or_OS_test_or_patch=True))
    print('Zero23 strengthened4lemmas:allSP modular page coverage/source-argument separation; aligned operands avoid segment-end crossing; no per-hit alignment or admission claim',flush=True)


if __name__=='__main__':main()
