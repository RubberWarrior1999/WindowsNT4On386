"""Target only the observed function, callers and relevant producer/lock imports."""
from v53_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
def main():
    source=REF/'consumer-images/ddraw.dll';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True;ops=[]
    for s in image.sections:
        if s.Characteristics&0x20000000:ops.extend(o for o in md.disasm(s.get_data(),base+s.VirtualAddress)if o.id)
    def row(o):return dict(rva=o.address-base,bytes=o.bytes.hex(),asm=o.mnemonic+' '+o.op_str)
    targets={0x1b00c,0x1ad5c,0x1b84f,0x1c090};references=[]
    imports={i.address:i.name.decode()for d in image.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    selected={'CreateDIBSection','DeleteObject','RtlAllocateHeap','RtlFreeHeap','WaitForSingleObject','ReleaseMutex'};providers=[]
    for i,o in enumerate(ops):
        if not o.group(CS_GRP_CALL)and not o.group(CS_GRP_JUMP):continue
        operand=o.operands[0]
        if operand.type==X86_OP_IMM and operand.imm-base in targets:
            references.append(dict(**row(o),target=operand.imm-base,context=[row(q)for q in ops[max(0,i-12):i+3]]))
        if operand.type==X86_OP_MEM and not operand.mem.base and not operand.mem.index and imports.get(operand.mem.disp)in selected:
            providers.append(dict(**row(o),provider=imports[operand.mem.disp],context=[row(q)for q in ops[max(0,i-14):i+6]]))
    helper=[];md.skipdata=False
    for o in md.disasm(image.get_data(0x1c090,0xb0),base+0x1c090):helper.append(row(o))
    assert helper[1]['asm']=='mov eax, dword ptr [esp + 8]'
    assert any(r['rva']==0x1c09a and r['asm']=='cmp dword ptr [ebp + 0x10], eax'for r in helper)
    emit('DDRAW-buffer-provenance-static-r1.json',dict(source_sha256=sha(source),targeted_entry_references=references,
      relevant_provider_sites=providers,shared_storage_guard=helper,
      argument_map_1B00C=['destination BITMAPINFO','destination pixel pointer','destination RECT','source BITMAPINFO','source pixel pointer','source RECT','source color key','destination color key','ROP'],
      shared_storage_guard_arguments=['destination pixel pointer','destination RECT','source pixel pointer','source RECT'],
      guard_first_property='Different source and destination pixel pointers return zero immediately; 0x1AD5C enters 0x1B00C only on a nonzero guard result.',
      producer_CreateDIBSection_site=0x17dc5,producer_has_explicit_output_bits_argument=True,
      contexts_are_linear_slices_not_a_global_dominance_proof=True,
      remaining='Bind the actual native Blt path and live buffer allocation/refcount to these typed arguments; prove ownership and serialized lifetime for the admitted surface domain.',
      no_global_inventory_repeated=True,system_admitted=False))
    print('Targeted DDRAW references and native DIB producer captured; no new module-wide catalog',flush=True)
if __name__=='__main__':main()
