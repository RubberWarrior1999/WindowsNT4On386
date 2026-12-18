"""Other generated helpers: similarity is not a permission to merge fault PCs."""
from compact_graphics_v24 import *

def main():
    folder=ROOT/'reserved-space-v24';modules=[];allgroups=[]
    for path in sorted(folder.glob('*.json')):
        r=json.loads(path.read_text())
        if not isinstance(r,dict) or 'operations' not in r or 'source' not in r:continue
        p=pefile.PE(r['source']);groups=collections.defaultdict(list)
        for o in r['operations']:
            begin=o['compatible_body_rva'];end=o['native_rva']-2;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;ins=list(md.disasm(p.get_data(begin,end-begin),begin));signature=[]
            for i in ins:
                line=i.mnemonic+' '+i.op_str
                if i.mnemonic.startswith('j') and i.operands and i.operands[0].type==X86_OP_IMM:
                    target=i.operands[0].imm
                    line=i.mnemonic+(' LOCAL+'+str(target-begin) if begin<=target<end else ' CONTINUATION' if target==o['end_rva'] else ' EXTERNAL '+hex(target))
                # The generated call/pop base recovery has a different SUB
                # immediate at each copy. Normalize only this local PC value.
                if i.mnemonic=='sub' and len(i.operands)==2 and i.operands[1].type==X86_OP_IMM and begin<=i.operands[1].imm<end:line='sub '+i.reg_name(i.operands[0].reg)+', LOCAL_PC'
                signature.append(line)
            groups[(o['operation'],tuple(signature))].append(dict(source_rva=o['source_rva'],entry_rva=begin,continuation_rva=o['end_rva'],body_bytes=end-begin))
        proposals=[]
        for (operation,signature),sites in groups.items():
            if len(sites)<2:continue
            item=dict(module=r['module'],operation=operation,copies=len(sites),sites=sites,normalized_instructions=list(signature),status='rejected_for_consolidation',reason='Distinct continuation PCs and producer-owned fault/context sites. Sharing would require an extra return selector or call/return ABI and may move observable fault EIP; no demonstrated hot-path saving.',applied=False)
            proposals.append(item);allgroups.append(item)
        modules.append(dict(module=r['module'],generated_operations=len(r['operations']),structurally_similar_groups=len(proposals),potentially_obsolete_bytes=r['occupancy'].get('potentially_obsolete',0),globally_free_original_bytes=0,indirect_sites=len(r['indirect_control_transfers']),unresolved_indirects_remain_quarantined=True))
    compact=json.loads((DEST/'manifest.json').read_text())
    trace=json.loads((DEST/'transfer-traces.json').read_text())
    report=dict(modules=modules,similarity_groups=allgroups,new_shared_hot_path_call_routines=0,obsolete_trampolines_deleted_from_disk=0,strict_original_block_reintegrations=dict(BSWAP=0,XADD=0,CMPXCHG=0,CMPXCHG8B=0,INVLPG=0),selected_386_operation_boundaries_bypassed=6,broad_overlay_pair_structural_JMPs_avoided=18,compact_pair_structural_JMPs_avoided=12,compact_pair_executed_JMPs_avoided_including_CPU_helpers=trace['net_pair_unconditional_jumps_avoided'],broad_pair_executed_JMPs_avoided_including_CPU_helpers=trace['broad_net_pair_unconditional_jumps_avoided'],compact_standalone_BSWAP_extra_structural_JMPs=1,compact_per_operation_CPU_calls_removed=True,
        compact_recovered_private_body_bytes=compact['recovered_private_body_bytes'],compact_reused_bytes=compact['reused_bytes'],compact_remaining_bytes=compact['remaining_bytes'],compact_physical_BSWAP_selectors_initialized_without_new_operation_selector=19,
        compact_shared_BTS_guards_initialized=2,compact_UP_BTS_call_sites_sharing_one_guard=11,limits='Generic XADD/CMPXCHG permission preflights and fault/COW bodies are retained. Legacy #UD regions remain referenced by range predicates and shared recovery paths. Computed transfers prevent claiming unrelated padding free. No new CMPXCHG8B/INVLPG allocation follows the higher priority work.')
    (folder/'helper-sharing.json').write_text(json.dumps(report,indent=2)+'\n');print('Helper similarity groups',len(allgroups),'merged',0,flush=True)

if __name__=='__main__':main()
