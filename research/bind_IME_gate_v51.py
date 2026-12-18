from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_MEM

def main():
    source=REF/'consumer-images/comctl32.dll';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    imports={entry.address:descriptor.dll.decode()+'!'+(entry.name.decode()if entry.name else '#'+str(entry.ordinal))for descriptor in image.DIRECTORY_ENTRY_IMPORT for entry in descriptor.imports}
    regions=[]
    for a,n in [(0x2d550,6),(0x2d566,6),(0x2d578,6),(0x38062,160)]:
        ops=[]
        for op in md.disasm(image.get_data(a,n),base+a):
            item=dict(rva=op.address-base,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
            if op.operands and op.operands[0].type==X86_OP_MEM and not op.operands[0].mem.base and not op.operands[0].mem.index:
                item['resolved_import']=imports.get(op.operands[0].mem.disp&0xffffffff)
            ops.append(item)
        regions.append(dict(start_rva=a,instructions=ops))
    emit('COMCTL-IME-gate-binding.json',dict(source_sha256=sha(source),regions=regions,
        installed_provider_analysis_sha256=sha(OUT/'installed-IMM-provider-analysis.json'),
        no_code_or_provider_changed=True))
    print(json.dumps(regions),flush=True)

if __name__=='__main__':main()
