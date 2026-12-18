"""Byte-anchored CLI coverage and direct helper call boundaries; no global atomicity inference."""
from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM

def cfg(image,start,limit=512):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;pending=[(start,'entry',0)];seen=set();rows={};calls={};external=[];ends=[]
    while pending:
        pc,irq,depth=pending.pop();key=(pc,irq)
        if key in seen:continue
        assert len(seen)<limit,('CFG bound',hex(start));seen.add(key)
        i=next(md.disasm(image.get_data(pc,15),pc,count=1));nxt=pc+i.size
        row=rows.setdefault(pc,dict(RVA=pc,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,IF_before=[]))
        if irq not in row['IF_before']:row['IF_before'].append(irq)
        newirq='0'if i.mnemonic=='cli'else'1'if i.mnemonic=='sti'else'unknown-restored'if i.mnemonic=='popfd'else irq
        if i.group(CS_GRP_RET)or i.mnemonic in['int3','ud2']:
            ends.append(dict(RVA=pc,kind=i.mnemonic,IF=irq));continue
        if i.group(CS_GRP_CALL):
            assert i.operands[0].type==X86_OP_IMM,('Indirect call not closed',hex(pc))
            dest=i.operands[0].imm
            if dest!=nxt:calls[pc]=dict(RVA=pc,destination=dest,IF_before=irq,transitive_effects_not_closed=True)
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM,('Computed branch not closed',hex(pc))
            dest=i.operands[0].imm
            if abs(dest-start)>4096:external.append(dict(RVA=pc,destination=dest));continue
            pending.append((dest,newirq,depth+1))
            if i.mnemonic=='jmp':continue
        pending.append((nxt,newirq,depth+1))
    return dict(entry=start,instructions=[rows[k]for k in sorted(rows)],calls=list(calls.values()),external_edges=external,ends=ends)

def main():
    path=REF/'sources/ntoskrnl.exe';image=pe(path.read_bytes());native=[]
    cases=[('SListPop',0x3e368,[0x3e36a,0x3e370,0x3e372,0x3e374]),
        ('SListPush',0x3e37c,[0x3e37e,0x3e380,0x3e382,0x3e384]),
        ('Compare64',0x3e3ec,[0x3e400,0x3e405,0x3e40a,0x3e40d,0x3e416,0x3e419]),
        ('AddLargeInteger',0x3e428,[0x3e433,0x3e435,0x3e447,0x3e449])]
    for name,start,protected in cases:
        flow=cfg(image,start);byPC={r['RVA']:r for r in flow['instructions']}
        assert not flow['calls']and not flow['external_edges']
        assert all(set(byPC[pc]['IF_before'])=={'0'}for pc in protected)
        native.append(dict(name=name,CFG=flow,protected_data_frontiers=protected,
            all_selected_protected_accesses_have_local_IF_zero=True,
            normal_flags_restoration_reuses_existing_function_relation=True,
            argument_snapshot_reads_before_CLI_possible=name=='Compare64',
            condition='Resident live ordinary RAM and stack, same-CPU maskable participants only; no NMI/DMA/other-CPU writers; caller keeps input snapshots stable',
            full_concurrency_fault_debug_or_MP_contract_not_implied=True))
    helper=cfg(image,0xf2c40);cas=cfg(image,0xf9d40)
    exports={e.address:e.name.decode()for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for flow in[helper,cas]:
        for call in flow['calls']:call['export_name']=exports.get(call['destination'],'private/local not an exact named export')
    assert set(c['destination']for c in helper['calls'])=={0x2cb0a,0x43b2c}
    assert set(c['destination']for c in cas['calls'])=={0x2cb0a}
    emit('native-IRQ-and-assistance-memory-contracts.json',dict(kernel_sha256=sha(path),native_routes=native,
        static_write_helper=helper,private_CAS_worker=cas,
        direct_scope='Anchored intraprocedural CFG; explicit external call boundaries retained, no callee or whole OS write-closure claim',
        direct_MDL_allocation_or_free_calls_in_these_two_helpers=False,
        direct_stack_object='PrepareWrite builds a128-byte synthetic trap-information record; it is not an MDL',
        native_MM_PFN_allocation_and_cleanup_inside_MmAccessFault_remain_transitive_obligations=True,
        protections_preserved=['User/supervisor PDE/PTE checks','PDE/PTE write checks and native COW resolution','PFN32MiB/VGA-hole restrictions','Saved IF guard before enabling interrupts for resolution','Bounded resolution retries','Revalidation before CLI-held commit'],
        cannot_remove_page_checks_or_replace_MM_with_stack_MDL_from_another_OS=True,
        residency_does_not_equal_allocation_lifetime_or_alias_exclusion=True,
        entry_or_native_name_does_not_imply_fault_rollback=True,
        private_workload_held_ownership_does_not_admit_all_callers=True,
        no_candidate_admitted_or_integrated=True))
    print('Four original selected native routes: all protected data frontiers under CLI. Direct helper CFGs:',len(helper['instructions']),len(cas['instructions']),'instructions; no direct MDL allocation; transitive MM remains open',flush=True)

if __name__=='__main__':main()
