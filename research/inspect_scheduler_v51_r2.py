"""NT4-specific scheduler publication candidates; no XP offsets or durations."""
from v51_common import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

def main():
    path=REF/'sources/ntoskrnl.exe';image=pe(path.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    exports={e.name.decode():e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    root=exports['KeGetCurrentThread'];root_ops=list(md.disasm(image.get_data(root,16),root))
    first=root_ops[0];assert first.mnemonic=='mov'and first.operands[1].type==X86_OP_MEM
    current=first.operands[1].mem;assert not current.base and not current.index and not current.segment
    slot=current.disp & 0xffffffff
    instructions={};data_spans=[]
    for section in image.sections:
        if not section.Characteristics&0x20000000:continue
        for op in md.disasm(section.get_data(),section.VirtualAddress):
            if op.id:instructions[op.address]=op
            else:data_spans.append([op.address,op.size])
    publications=[];stack_switches=[]
    def record(op):return dict(rva=op.address,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
    for pc,op in sorted(instructions.items()):
        if op.mnemonic!='mov'or len(op.operands)!=2:continue
        dst,src=op.operands
        if dst.type==X86_OP_MEM and not dst.mem.segment and (dst.mem.disp & 0xffffffff)==slot and not dst.mem.base and not dst.mem.index:
            following=list(md.disasm(image.get_data(pc,192),pc))
            publications.append(dict(**record(op),following=[record(x)for x in following[:36]]))
        if dst.type==X86_OP_REG and op.reg_name(dst.reg)=='esp'and src.type==X86_OP_MEM:
            stack_switches.append(record(op))
    selected={name:dict(rva=exports[name],instructions=[record(op)for op in md.disasm(image.get_data(exports[name],256),exports[name])][:60])for name in ['KeGetCurrentThread','KeWaitForSingleObject','KeWaitForMultipleObjects']if name in exports}
    emit('NT4-scheduler-publication-candidates.json',dict(source=str(path),source_sha256=sha(path),
        source_is_static_reference_not_live_kernel=True,export_roots=selected,current_thread_absolute_slot=slot,
        slot_derived_from_this_NT4_export=True,publications=publications,memory_ESP_loads=stack_switches,
        linear_decode_data_spans=data_spans,linear_decode_is_not_reference_closure=True,
        logical_state_is_not_execution_identity=True,exclusive_IRQ_DPC_accounting=False,
        corrected_timing_intervals=[],XP_Waiting_PCR_ESP_counterexamples_retained=True,
        next_obligation='Bind publication and actual stack handoff to live NT4 instruction retirement, including interrupt/task transitions; no subtractive timing correction'))
    print('NT4 absolute current-thread slot',hex(slot),'publication candidates',len(publications),'memory ESP loads',len(stack_switches),flush=True)

if __name__=='__main__':main()
