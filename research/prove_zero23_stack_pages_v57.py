"""Conditional synchronous-init proof, not a hidden-segment or NMI certificate."""
from v57_common import *
from formal_guard_v57 import prove
from audit_runtime_interlocked_v55 import Resident
import z3

def main():
    sp=z3.BitVec('Zero23ResidentSP57',32);offset=z3.BitVec('Zero23ResidentOffset57',32);page=lambda x:z3.LShR(x,12)
    pre=z3.And(z3.UGE(sp,0x100),z3.ULE(sp,0xffffff00),z3.ULT(offset,128))
    bad=z3.And(page(sp-148+offset)!=page(sp-180),page(sp-148+offset)!=page(sp-1))
    q=prove('Zero23-57-local-pages-covered-by-successful-prologue-writes',pre,bad);assert q['accepted'];emit('context-zero23/local-page-coverage.json',q)
    pte=z3.BitVec('Zero23ResidentPTE57',32)
    bits=prove('Zero23-57-already-dirty-accessed-stack-pages-idempotent',pte&0x61==0x61,(pte|0x60)!=pte);assert bits['accepted'];emit('context-zero23/stack-AD-idempotence.json',bits)
    i=z3.BitVec('Zero23CodeOffset57',32);code=0x801f2c40
    fetch=prove('Zero23-57-initialization-fetch-same-present-entry-page',z3.ULT(i,0xf2cbd-0xf2c40),page(z3.BitVecVal(code,32)+i)!=page(z3.BitVecVal(code,32)));assert fetch['accepted'];emit('context-zero23/init-code-page.json',fetch)
    original=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();candidate=(OUT/'context-zero23/candidate-helper.bin').read_bytes()
    assert original[:0x19]==candidate[:0x19]and original[0x31:]==candidate[0x31:]
    assert original[:0x19].hex()=='5589e581eca0000000535657fce8000000005b81eb522c0f00'
    descriptors=[]
    for label in ['paint-diagnostic386-r2','paint-startup386-r1']:
        f=OUT/label/'reports/run';meta=read(f/'result.json');ram=f/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];c=Resident.__new__(Resident);c.data=ram.read_bytes();rows=[]
        for selector in [0x10,0x23]:
            raw=c.read(0x80036000+(selector&~7),8);lo,base0,base1,access,high,base2=struct.unpack('<HHBBBB',raw)
            base=base0|(base1<<16)|(base2<<24);limit=lo|((high&15)<<16);limit=(limit<<12)|4095 if high&0x80 else limit
            rows.append(dict(selector=selector,GDT_descriptor=raw.hex(),base=base,limit=limit,access=access,flat=base==0 and limit==0xffffffff))
        descriptors.append(dict(cohort=label,RAM_sha256=sha(ram),descriptors=rows));assert all(r['flat']for r in rows)
    emit('context-zero23/synchronous-initialization-contract.json',dict(time_UTC=utcnow(),
        status='PROVED_CONDITIONAL_STACK_PAGE_COVERAGE_AND_IDENTICAL_CONTINUATION',proofs=[q,bits,fetch],
        original_prefix_before_window_identical=True,entry_stack_writes={'saved_EBP':'SP-4..SP-1','saved_registers':'SP-168..SP-165, SP-172..SP-169, SP-176..SP-173','CALLnext':'SP-180..SP-177'},
        local_context='SP-148..SP-21',saved_caller_context='SP+20..SP+55, already written by caller PUSHFD/PUSHAD',
        argument_fields='SP+8..SP+15 already written by caller argument pushes',
        source_frame_relation_sha256=sha(OUT/'context-zero20/direct-caller-census.json'),
        reused_physical_alias_separation_and_overwrite_laws_sha256=sha(OUT/'context-zero23/domain-and-overwrite-composition.json'),
        GDT_descriptor_support=descriptors,hidden_current_DS_ES_SS_selector_and_cache_values_not_directly_captured_in_NT4=True,
        explicit_domain=['Normal NT4 flat kernel data/stack segment convention; current ES/DS/SS linear addresses agree',
            'Owned ordinary resident kernel stack and caller context; stable mappings and permissions during initialization',
            'Actual selected caller has executed PUSHFD/CLI/PUSHAD and argument pushes; ordinary IRQ remains disabled',
            'No debugger/NMI/DMA intervention changing mapping, segment cache, frame relation or source bytes during modified initialization',
            'Fixed instruction bytes, complete code page present from entry; no self-modification in initialization'],
        synchronous_case_split=['Fault beforeF2C59: identical prefix bytes and states',
            'Initialization throughF2CBD: prior successful stack writes cover every context page; prior caller writes cover source/arguments; under stated segments/mapping no new paging/segment fault',
            'AtF2CBD: all8GPR,FLAGS,entire physical data RAM correspond by previous source-disjointness/overwrite composition; samePC',
            'Remaining code including all guard,STI/CLI,MM calls,exception calls,RET,actual return-PC stack values and late hook addresses identical; couple unchanged external behavior without claiming callee success'],
        original_memory_protection_checks_and_atomicity_windows_unchanged=True,
        no_new_MDL_allocation_or_lifetime_behavior_added=True,
        current_segment_cache_direct_evidence_and_initialization_debug_NMI_consumers_still_open=True,
        zero20_debug_negative_retained_not_transferred_as_zero23_certificate=True,
        no_OS_patch_or_full_architectural_or_system_admission=True))
    print('Zero23 conditional synchronous init:stack-page coverage,ADidempotence,code-page3lemmas pass;GDTflat snapshots;hidden segment evidence/debug/NMI remain open',flush=True)

if __name__=='__main__':main()
