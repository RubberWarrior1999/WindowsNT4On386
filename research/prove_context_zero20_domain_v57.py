"""Concrete selected-caller stack relation, physical alias separation, overwrite laws."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    plan=read(OUT/'context-zero20/predeclared.json');sp=z3.BitVec('Zero20_helperSP57',32);i=z3.BitVec('Zero20_i57',32);j=z3.BitVec('Zero20_j57',32)
    local=sp-148;ctx=sp+20;records=[]
    specs=[('local_injective',z3.And(z3.ULT(i,128),z3.ULT(j,128),i!=j),e.physical(local+i)==e.physical(local+j)),
        ('saved_context_vs_local',z3.And(z3.ULT(i,36),z3.ULT(j,128)),e.physical(ctx+i)==e.physical(local+j)),
        ('argument_fields_vs_local',z3.And(z3.ULT(i,8),z3.ULT(j,128)),e.physical(sp+8+i)==e.physical(local+j))]
    for name,pre,bad in specs:
        q=prove('Zero20-57-'+name,pre,bad,timeout_ms=30000);emit('context-zero20/'+name+'.json',q);records.append(q)
    M=z3.Array('Zero20_RAM57',z3.BitVecSort(32),z3.BitVecSort(8));a=z3.BitVec('Zero20_addressA57',32);b=z3.BitVec('Zero20_addressB57',32);v=z3.BitVec('Zero20_value57',8);w=z3.BitVec('Zero20_valueB57',8)
    laws=[('overwrite_zero',z3.BoolVal(True),z3.Store(z3.Store(M,a,e.bv(0,8)),a,v)!=z3.Store(M,a,v)),
        ('commute_independent_stores',a!=b,z3.Store(z3.Store(M,a,v),b,w)!=z3.Store(z3.Store(M,b,w),a,v)),
        ('independent_read_stability',a!=b,z3.Select(z3.Store(M,a,v),b)!=z3.Select(M,b))]
    for name,pre,bad in laws:
        q=prove('Zero20-57-'+name,pre,bad);emit('context-zero20/'+name+'.json',q);records.append(q)
    assert all(q['accepted']for q in records)
    parent=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    copy=list(md.disasm(parent[0x31:0x7d],0xf2c71))
    expected=[0x44,0x40,0x3c,0x5c,0x60,0x58,0x54,0x70,0x68,0x6c,0x64,0x74]
    destinations=[op.operands[0].mem.disp for op in copy if op.mnemonic=='mov'and op.operands[0].type==3 and md.reg_name(op.operands[0].mem.base)=='edi']
    assert destinations==expected and len(set(destinations))==12 and sorted(destinations)==plan['skipped_offsets']
    # Fresh source values can only be read from saved context[0:36] or argument[SP+8:16].
    reads=[op.operands[1]for op in copy if op.mnemonic=='mov'and len(op.operands)==2 and op.operands[1].type==3]
    assert all((md.reg_name(x.mem.base)=='esi'and 0<=x.mem.disp<=32)or(md.reg_name(x.mem.base)=='ebp'and x.mem.disp==0x10)for x in reads)
    # Existing five selected-prefix proofs already establish frame=callerSP-36,
    # call-boundary ESP=frame-16 and push of return PC -> helperSP=frame-20.
    summary=read(ROOT/'performance-v56/scalar-composition/normal-summary.json')
    emit('context-zero20/domain-and-overwrite-composition.json',dict(time_UTC=utcnow(),proofs=records,
        saved_context_relation='context=helper_entry_ESP+20 from accepted selected scalar caller-prefix contracts',
        parent_scalar_summary_sha256=sha(ROOT/'performance-v56/scalar-composition/normal-summary.json'),selected_callers=len(summary['contracts']),old_prefix_queries_not_replayed=True,
        physical_page_map_arbitrary_stable_noninjective=True,no_stack_alignment_or_absolute_address_range_needed_for_separation=True,
        original_copy_destinations=destinations,copy_reads_from_physically_disjoint_saved_context_and_arguments=True,
        final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation=True,
        initialized_context_barrier_original_RVA=0xf2cbd,candidate_RVA=0xf2cbd+11,
        no_full_CPU_initialization_fault_debug_NMI_instruction_fetch_or_external_MM_callee_certificate=True,
        candidate_source_overlap_negative_sha256=sha(OUT/'context-zero20/bytes-adversarial_context_overlap.json'),
        no_unconditional_helper_substitution_or_system_admission=True))
    print('Zero20 selected caller physical separation3 proofs + overwrite/commutation3 laws;12 concrete overwritten fields bound; external/fault/debug open',flush=True)

if __name__=='__main__':main()
