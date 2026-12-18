"""Bound the observed 24-bpp function and its actual entry references."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
def main():
    source=REF/'consumer-images/ddraw.dll';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    entry=0x1b00c;a=0x1b17c;b=a+5;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    todo=[entry];ops={};edges={};calls=[];unknown=[]
    def executable(r):return any(s.Characteristics&0x20000000 and s.VirtualAddress<=r<s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData)for s in image.sections)
    while todo:
        pc=todo.pop()
        if pc in ops:continue
        assert len(ops)<10000,'Unexpected unbounded function graph'
        if not executable(pc):unknown.append(dict(rva=pc,reason='edge outside file-backed executable image'));continue
        decoded=list(md.disasm(image.get_data(pc,15),pc,count=1));assert decoded,hex(pc)
        o=decoded[0];ops[pc]=o;targets=[]
        if o.group(CS_GRP_RET):pass
        elif o.group(CS_GRP_JUMP):
            if o.operands[0].type==X86_OP_IMM:targets.append(o.operands[0].imm)
            else:unknown.append(dict(rva=pc,reason='computed jump'))
            if o.mnemonic!='jmp':targets.append(pc+o.size)
        else:
            targets.append(pc+o.size)
            if o.group(CS_GRP_CALL):calls.append(dict(rva=pc,asm=o.mnemonic+' '+o.op_str))
        edges[pc]=targets;todo.extend(targets)
    covered={}
    for r,o in ops.items():
        for at in range(r,r+o.size):assert at not in covered,('Overlapping reachable instruction',hex(r));covered[at]=r
    region={r for r in ops if a<=r<b};assert region=={a,a+3}
    incoming=[dict(source=r,target=t)for r,ts in edges.items()for t in ts if t in region and r not in region]
    assert incoming==[dict(source=0x1b179,target=a)]
    assert all(not any(x.type==X86_OP_MEM for x in ops[r].operands)or ops[r].mnemonic=='lea'for r in region)
    inherited=next(r for r in read(ROOT/'performance-v50/arithmetic-admission.json')['rows']if r['module']=='ddraw.dll')
    assert sha(source)==inherited['source_sha256']and image.get_data(a,5).hex()==inherited['compact_patch_recipe']['old']
    assert inherited['normal_window_proof']['proved']and inherited['normal_window_proof']['precondition']=='true'
    md.skipdata=True;direct=[]
    for s in image.sections:
        if not s.Characteristics&0x20000000:continue
        for o in md.disasm(s.get_data(),base+s.VirtualAddress):
            if not o.id or not(o.group(CS_GRP_CALL)or o.group(CS_GRP_JUMP))or o.operands[0].type!=X86_OP_IMM:continue
            target=o.operands[0].imm-base
            if target==entry or a<=target<b:direct.append(dict(source=o.address-base,target=target,asm=o.mnemonic+' '+o.op_str))
    relocated=[]
    for block in image.DIRECTORY_ENTRY_BASERELOC:
        for r in block.entries:
            if r.type==3:
                value=struct.unpack('<I',image.get_data(r.rva,4))[0]-base
                if value==entry or a<=value<b:relocated.append(dict(field=r.rva,target=value))
    predecessors={r:set()for r in ops}
    for r,ts in edges.items():
        for t in ts:
            if t in predecessors:predecessors[t].add(r)
    dom={r:({entry}if r==entry else set(ops))for r in ops};changed=True
    while changed:
        changed=False
        for r in sorted(ops):
            if r==entry:continue
            v={r}|set.intersection(*(dom[p]for p in predecessors[r]))
            if v!=dom[r]:dom[r]=v;changed=True
    result=dict(source_sha256=sha(source),entry=entry,reachable_instructions=len(ops),
      reachable_extent=[min(ops),max(r+o.size for r,o in ops.items())],window=[a,b],
      instructions=[dict(rva=r,bytes=o.bytes.hex(),asm=o.mnemonic+' '+o.op_str,successors=edges[r])for r,o in sorted(ops.items())],
      calls=calls,unknown_edges=unknown,entry_dominates_window=entry in dom[a],incoming_window_edges=incoming,
      window_has_no_data_or_stack_accesses=True,unchanged_ADD_overwrites_all_six_arithmetic_flags=True,
      old=inherited['compact_patch_recipe']['old'],new=inherited['compact_patch_recipe']['new'],
      endpoint_proof_reused_without_rerun=inherited['normal_window_proof'],
      entry_and_window_same_page=entry>>12==a>>12==(b-1)>>12,
      direct_entry_or_window_references=direct,relocated_entry_or_window_pointers=relocated,
      debug_instruction_end_offsets=[3,5],first_instruction_CF_OF_difference_is_allowed_only_as_actual_modified_code_debug_state=True,
      observed_frequency_in_v51=12,observed_distinct_operands_in_v51=3,
      pending=['Callers and surface-buffer provenance/lifetime, including any data-code alias',
        'Code readers/copies/generated consumers and computed ingress',
        'Actual modified-function debug/recovery validation',
        'Admission before canonical private integration and new A/B API timing'],
      local_composition_closed=not unknown,system_admitted=False,system_integrated=False)
    emit('DDRAW-function-contract-r1.json',result)
    print(json.dumps({k:result[k]for k in ['reachable_instructions','reachable_extent','unknown_edges','direct_entry_or_window_references','relocated_entry_or_window_pointers','local_composition_closed']}),flush=True)
if __name__=='__main__':main()
