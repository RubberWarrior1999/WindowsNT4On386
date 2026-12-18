"""Reproduce the 845-site census and distinguish direct target exclusions."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_MEM,X86_OP_REG,X86_OP_IMM
from collections import Counter,deque

def main():
    source=REF/'consumer-images/gdi32.dll';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    assert sha(source)==read(PREV/'GDI-target-reference-audit.json')['source_sha256']
    a,b=0x16d32,0x16d3d;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    imports={e.address:dict(module=d.dll.decode().lower(),name=e.name.decode()if e.name else None,ordinal=e.ordinal)
             for d in image.DIRECTORY_ENTRY_IMPORT for e in d.imports}
    executable=[(s.VirtualAddress,s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData))for s in image.sections if s.Characteristics&0x20000000]
    def iscode(rva):return any(x<=rva<y for x,y in executable)
    allops={};sites=[]
    for section in image.sections:
        if not section.Characteristics&0x20000000:continue
        for op in md.disasm(section.get_data(),base+section.VirtualAddress):
            if not op.id:continue
            allops[op.address-base]=op
            if not(op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL))or op.operands[0].type==X86_OP_IMM:continue
            operand=op.operands[0];row=dict(rva=op.address-base,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
            if operand.type==X86_OP_MEM:
                mem=operand.mem;row['address_expression']=dict(base=op.reg_name(mem.base)if mem.base else None,
                    index=op.reg_name(mem.index)if mem.index else None,scale=mem.scale,displacement=mem.disp&0xffffffff,
                    segment=op.reg_name(mem.segment)if mem.segment else None)
                if not mem.base and not mem.index and(mem.disp&0xffffffff)in imports:
                    imp=imports[mem.disp&0xffffffff];row.update(category='PE_IMPORT_IAT',imported=imp,
                        direct_target_window_exclusion='Conditional on ordinary PE loader binding to the named external module export; callbacks/transitive returns are separate')
                elif not mem.base and not mem.index:
                    slot=(mem.disp&0xffffffff)-base;row['slot_rva']=slot
                    try:value=struct.unpack('<I',image.get_data(slot,4))[0]
                    except (struct.error,ValueError):value=None
                    row.update(category='ABSOLUTE_NON_IAT_SLOT',initial_slot_value=value)
                elif mem.index and not mem.base:row['category']='INDEXED_ABSOLUTE_TABLE'
                else:row['category']='REGISTER_BASED_MEMORY_TARGET'
            elif operand.type==X86_OP_REG:row.update(category='REGISTER_TARGET',register=op.reg_name(operand.reg))
            else:row['category']='OTHER'
            sites.append(row)
    assert len(sites)==845,len(sites)
    # Rooted recursive decode is a separate evidence layer. Linear-only sites
    # remain unknown rather than being declared data or unreachable.
    roots={e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if iscode(e.address)}
    if iscode(image.OPTIONAL_HEADER.AddressOfEntryPoint):roots.add(image.OPTIONAL_HEADER.AddressOfEntryPoint)
    for block in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type!=3:continue
            value=struct.unpack('<I',image.get_data(e.rva,4))[0]-base
            if iscode(value):roots.add(value)
    md.skipdata=False;todo=deque(sorted(roots));visited={};unknown=[]
    while todo:
        pc=todo.popleft()
        if pc in visited or not iscode(pc):continue
        decoded=list(md.disasm(image.get_data(pc,15),base+pc,count=1))
        if not decoded:unknown.append(dict(rva=pc,reason='decode failure'));continue
        op=decoded[0];visited[pc]=op
        if op.group(CS_GRP_RET):continue
        if op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL):
            if op.operands[0].type==X86_OP_IMM:todo.append(op.operands[0].imm-base)
            else:unknown.append(dict(rva=pc,reason='computed edge'))
            if op.group(CS_GRP_JUMP)and op.mnemonic=='jmp':continue
        if op.mnemonic not in ['ud2','int3','hlt']:todo.append(pc+op.size)
    for row in sites:row['rooted_decode_reached']=row['rva']in visited
    result=dict(source_sha256=sha(source),target_window=[a,b],linear_census=845,
        categories=dict(Counter(r['category']for r in sites)),
        rooted_sites=sum(r['rooted_decode_reached']for r in sites),root_count=len(roots),
        rooted_instructions=len(visited),rooted_unknown_edges=unknown,
        roots_are_overapproximate_exports_entry_and_relocated_code_pointers=True,
        linear_only_is_not_a_proof_of_unreachability=True,sites=sites,
        actual_target_inside_function_entry=0x16d05,system_admitted=False)
    emit('GDI-indirect-classification-r1.json',result)
    print(json.dumps({k:v for k,v in result.items()if k not in ['sites','rooted_unknown_edges']}),flush=True)

if __name__=='__main__':main()
