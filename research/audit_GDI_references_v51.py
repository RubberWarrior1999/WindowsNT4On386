"""Target-specific reference audit, preserving unresolved computed/data readers."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM

def main():
    path=REF/'consumer-images/gdi32.dll';raw=path.read_bytes();image=pe(raw);base=image.OPTIONAL_HEADER.ImageBase
    a,b=0x16d32,0x16d3d;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    exports=[dict(name=e.name.decode()if e.name else None,rva=e.address)for e in image.DIRECTORY_ENTRY_EXPORT.symbols if a<=e.address<b]
    literals=[]
    for rva in range(a,b):
        needle=struct.pack('<I',base+rva);at=0
        while True:
            at=raw.find(needle,at)
            if at<0:break
            literals.append(dict(file_offset=at,target_rva=rva));at+=1
    relocations=[]
    for block in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[]):
        for entry in block.entries:
            if entry.type==3:
                value=struct.unpack('<I',image.get_data(entry.rva,4))[0]
                if base+a<=value<base+b:relocations.append(dict(location_rva=entry.rva,target_rva=value-base))
    branches=[];computed=0
    for section in image.sections:
        if not section.Characteristics&0x20000000:continue
        for op in md.disasm(section.get_data(),base+section.VirtualAddress):
            if not op.id or not(op.group(CS_GRP_CALL)or op.group(CS_GRP_JUMP)):continue
            if op.operands and op.operands[0].type==X86_OP_IMM:
                target=op.operands[0].imm-base
                if a<=target<b:branches.append(dict(source_rva=op.address-base,target_rva=target,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str))
            else:computed+=1
    oldfn=read(OUT/'GDI-PolyTextOutW-function-contract.json')
    emit('GDI-target-reference-audit.json',dict(source_sha256=sha(path),window=[a,b],
        exports_into_window=exports,encoded_absolute_pointer_occurrences=literals,HIGHLOW_relocation_targets=relocations,
        linear_decoded_direct_branches_into_window=branches,linear_computed_branches_or_calls=computed,
        reachable_function_incoming_edges=oldfn['incoming_window_edges'],
        same_length_same_outer_successor=True,no_function_prologue_or_stack_operation_changed=True,
        linear_sweep_is_not_recursive_code_data_closure=True,
        unresolved_indirect_branches_not_proved_disjoint=True,
        caller_supplied_code_read_copy_or_generated_template_inputs_not_closed=True,
        finite_zero_profile_counts_cannot_establish_absence=True,
        performance_debugger_allows_new_instruction_boundaries=True,
        system_admission=False,
        decision='PENDING whole-module indirect entries and code-as-data consumer closure; functional/debugger/component evidence evaluated separately'))
    print('GDI target audit: exports',exports,'literal pointers',literals,'relocation targets',relocations,'direct branches',branches,'computed paths unresolved',computed,flush=True)

if __name__=='__main__':main()
