"""Close a bounded suffix/helper consumer question, retaining wider UNKNOWN gates."""
from v54_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_EBP,X86_REG_ESP,X86_REG_EDX,X86_REG_EDI,X86_REG_EBX

def main():
    image=REF/'consumer-images/ddraw.dll';p=pe(image.read_bytes())
    assert sha(image)=='3cf115b2a71ef27eee91c0d8cee1407d240a26b0494cd07c2fcedcf75059d1e5'
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    inherited=read(ROOT/'performance-v52/DDRAW-function-contract-r1.json')
    assert inherited['source_sha256']==sha(image)
    instructions={r['rva']:r for r in inherited['instructions']}
    def suffix(start):
        result=set();todo=[start]
        while todo:
            a=todo.pop()
            if a in result:continue
            assert a in instructions,hex(a)
            result.add(a);todo+=instructions[a]['successors']
        return sorted(result)
    helper={};todo=[0x1cb4e]
    while todo:
        a=todo.pop()
        if a in helper:continue
        op=next(md.disasm(p.get_data(a,15),a,count=1));helper[a]=op
        assert not op.group(CS_GRP_CALL)
        if op.group(CS_GRP_RET):continue
        if op.group(CS_GRP_JUMP):
            assert op.operands[0].type==X86_OP_IMM
            todo.append(op.operands[0].imm)
            if op.mnemonic=='jmp':continue
        todo.append(a+op.size)
    assert len(helper)==193
    memory=[]
    for a,op in sorted(helper.items()):
        for operand in op.operands:
            if operand.type==X86_OP_MEM and op.mnemonic!='lea':
                mem=operand.mem
                assert mem.base in [X86_REG_EBP,X86_REG_ESP,X86_REG_EDX,X86_REG_EDI,X86_REG_EBX]
                assert mem.index==0 and mem.segment==0
                memory.append(dict(RVA=a,asm=op.mnemonic+' '+op.op_str,
                    base=op.reg_name(mem.base),displacement=mem.disp,width=operand.size,
                    access=operand.access))
    sites=[]
    for site in [0x1b14a,0x1b17c]:
        nodes=suffix(site);calls=[]
        for a in nodes:
            op=next(md.disasm(bytes.fromhex(instructions[a]['bytes']),a,count=1))
            if op.group(CS_GRP_CALL):
                assert op.operands[0].type==X86_OP_IMM and op.operands[0].imm==0x1cb4e
                calls.append(dict(RVA=a,target=op.operands[0].imm))
        assert calls==[dict(RVA=0x1b18b,target=0x1cb4e)]
        sites.append(dict(site=site,suffix_instruction_count=len(nodes),suffix_RVAs=nodes,
            only_outgoing_call=calls[0],no_indirect_suffix_calls=True,
            no_suffix_opcode_template_decoder_or_generator=True,
            native_buffer_access_range_and_ownership_not_inferred_from_CFG=True))
    overlaps=[]
    for block in p.DIRECTORY_ENTRY_BASERELOC:
        for relocation in block.entries:
            if relocation.type==0:continue
            # All actual fixups in this image must be the declared four-byte kind.
            assert relocation.type==3
            for site in [0x1b14a,0x1b17c]:
                if relocation.rva<site+3 and site<relocation.rva+4:
                    overlaps.append(dict(site=site,relocation_RVA=relocation.rva))
    assert not overlaps
    exports=[dict(name=x.name.decode() if x.name else None,RVA=x.address)
        for x in p.DIRECTORY_ENTRY_EXPORT.symbols]
    assert all(not s<=x['RVA']<s+3 for s in [0x1b14a,0x1b17c] for x in exports)
    assert not hasattr(p,'DIRECTORY_ENTRY_TLS')
    emit('bounded-consumer-closure.json',dict(source_sha256=sha(image),sites=sites,
        helper=dict(entry=0x1cb4e,instructions=len(helper),calls=[],indirect_branches=[],
            memory_operands=memory,explicit_memory_bases=['ebp','esp','edx','edi','ebx'],
            EBX_tail_source_definition='1CC83: lea ebx,[ecx+edx-4]; 1CC8B: mov dl,[ebx]',
            pixel_addresses_derived_from_caller_arguments=True,
            absence_of_code_alias_for_arbitrary_arguments_not_proved=True),
        loader_metadata=dict(overlapping_relocations=overlaps,exports=exports,TLS_directory=False,
            changed_windows_not_export_entries=True,
            no_general_loader_or_integrity_bypass_claim=True),
        newly_closed=['The suffix reached from either priority site has only one outgoing helper call',
            'That 193-instruction pixel helper has no calls or computed jumps',
            'All explicit helper data-memory operands use stack or pixel-pointer registers',
            'The changed windows overlap no PE relocation or export entry'],
        pending=['Mutable HEL/device callback initialization and update paths remain incomplete',
            'Other necessary code consumers outside this bounded suffix remain unclassified',
            'A register-base census does not establish native ownership or no-code-alias globally',
            'Native-provider loss/reallocation and complete recovery domain remain unclosed'],
        accepted_arithmetic_certificates_rerun=False,system_admission=False,system_integration=False))
    print('Bounded suffix/helper closed; wider callback/native/consumer obligations remain UNKNOWN',flush=True)

if __name__=='__main__':main()
