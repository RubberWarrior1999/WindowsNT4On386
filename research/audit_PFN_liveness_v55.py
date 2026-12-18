"""Bound register/flag liveness after the actual PTE mask, retaining cold exception edges."""
from v55_common import *
from formal_guard_v55 import prove
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM,X86_OP_REG,X86_REG_EAX,X86_REG_EFLAGS
import z3

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());scope=read(OUT/'memory-range/aligned-PFN-opportunity-contract-r2.json')
    start=scope['actual_prepare_write_mask_instructions'][0]['RVA']
    flow=read(OUT/'resident-PrepareWrite-CFG-closure-r2.json')['steady_state_CFG'];known={r['RVA']:r for r in flow['instructions']}
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    decoded={pc:next(md.disasm(bytes.fromhex(row['bytes']),pc,count=1))for pc,row in known.items()}
    initial=decoded[start];assert initial.mnemonic=='and'and initial.op_str=='eax, 0xfffff000'
    queue=[(start+initial.size,True,True)];seen=set();uses={};kills={};branches={};boundaries=[];unexpected=[]
    while queue:
        pc,eax_taint,flags_taint=queue.pop();key=(pc,eax_taint,flags_taint)
        if key in seen:continue
        seen.add(key);assert len(seen)<1024
        if not eax_taint and not flags_taint:continue
        if pc not in decoded:unexpected.append(dict(RVA=pc,reason='Outside bound CFG'));continue
        i=decoded[pc];reads,writes=i.regs_access();asm=i.mnemonic+' '+i.op_str
        reads_eax=X86_REG_EAX in reads
        if eax_taint and reads_eax:
            if i.mnemonic=='cmp'and len(i.operands)==2 and i.operands[0].type==X86_OP_REG and i.operands[0].reg==X86_REG_EAX and i.operands[1].type==X86_OP_IMM:
                uses[pc]=dict(RVA=pc,bytes=i.bytes.hex(),asm=asm,threshold=i.operands[1].imm)
            else:unexpected.append(dict(RVA=pc,reason='Value use beyond range comparisons',asm=asm))
        if i.mnemonic in['cmp','test','and','or','xor','add','sub']:
            flags_taint=eax_taint and reads_eax
        if X86_REG_EAX in writes:
            if reads_eax and eax_taint:unexpected.append(dict(RVA=pc,reason='Tainted read/modify/write needs separate relation',asm=asm))
            else:
                if eax_taint:kills[pc]=dict(RVA=pc,bytes=i.bytes.hex(),asm=asm)
                eax_taint=False
        if i.group(CS_GRP_CALL)or i.group(CS_GRP_RET):
            boundaries.append(dict(RVA=pc,asm=asm,EAX_value_live=eax_taint,arithmetic_flags_live=flags_taint,
                transitive_call_or_return_not_composed=True));continue
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM;dest=i.operands[0].imm
            if i.mnemonic!='jmp'and flags_taint:branches[pc]=dict(RVA=pc,asm=asm,only_unsigned_CF_condition=i.mnemonic in['jb','jae'])
            queue.append((dest,eax_taint,flags_taint))
            if i.mnemonic=='jmp':continue
        queue.append((pc+i.size,eax_taint,flags_taint))
    assert not unexpected,unexpected
    assert {u['threshold']for u in uses.values()}=={0x2000000,0xa0000,0x100000}
    assert all(b['only_unsigned_CF_condition']for b in branches.values())
    x=z3.BitVec('PrepareWrite_PTE_branch_liveness',32);masked=x&z3.BitVecVal(0xfffff000,32)
    relation=prove('PrepareWrite-each-aligned-range-branch-CF',z3.BoolVal(True),
        z3.Or(*[z3.ULT(x,z3.BitVecVal(k,32))!=z3.ULT(masked,z3.BitVecVal(k,32))for k in[0x2000000,0xa0000,0x100000]]))
    assert relation['accepted']
    assert any(b['arithmetic_flags_live']for b in boundaries)
    assert not any(b['EAX_value_live']for b in boundaries)
    emit('memory-range/PrepareWrite-PFN-liveness.json',dict(source_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),
        resident_CFG_sha256=sha(OUT/'resident-PrepareWrite-CFG-closure-r2.json'),start_RVA=start,
        explored_CFG_states=len(seen),all_tainted_EAX_uses=list(uses.values()),EAX_kill_frontiers=list(kills.values()),
        tainted_condition_branches=list(branches.values()),each_unsigned_branch_relation=relation,
        uncomposed_boundaries=boundaries,
        conclusion='PTE-derived EAX is used only by three aligned comparisons before being killed. Each unsigned decision is equal, but cold exception call still observes differing arithmetic flags.',
        not_a_full_helper_equivalence_or_admission=True,no_binary_variant_emitted=True,
        cold_original_frontier_or_composed_exception_context_contract_still_required=True,
        per_hit_memory_lifetime_and_debug_continuity_not_inferred=True))
    print('PFN liveness:',len(seen),'CFG states;',len(uses),'range uses; EAX killed before all external boundaries; cold arithmetic flags remain live')

if __name__=='__main__':main()
