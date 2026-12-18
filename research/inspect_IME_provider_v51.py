"""Inspect the exact installed IMM provider, without installing or forcing IME."""
from v51_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_RET,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM

def main():
    disk=PREV/'directdraw-s3-386-r1/vm/disk-cas-lab.img';fs=FAT16(disk)
    try:raw=fs.content('/WINNT/SYSTEM32/IMM32.DLL')
    finally:fs.close()
    image=pe(raw);base=image.OPTIONAL_HEADER.ImageBase
    imports={entry.address:(descriptor.dll.decode()+'!'+entry.name.decode())for descriptor in getattr(image,'DIRECTORY_ENTRY_IMPORT',[])for entry in descriptor.imports if entry.name}
    exports={entry.name.decode():entry.address for entry in image.DIRECTORY_ENTRY_EXPORT.symbols if entry.name}
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[]
    for name in ['ImmCreateContext','ImmGetContext','ImmReleaseContext','ImmGetCompositionStringA','ImmGetCompositionStringW','ImmSetCompositionStringA','ImmSetCompositionStringW','ImmAssociateContext','ImmIsIME','ImmGetDefaultIMEWnd']:
        if name not in exports:rows.append(dict(name=name,missing=True));continue
        pc=exports[name];ops=[];seen=set()
        while pc not in seen and len(ops)<32:
            seen.add(pc);op=next(md.disasm(image.get_data(pc,15),base+pc,count=1))
            record=dict(rva=pc,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
            if op.mnemonic in ['call','jmp']and op.operands:
                arg=op.operands[0]
                if arg.type==3 and not arg.mem.base and not arg.mem.index:record['import']=imports.get(arg.mem.disp&0xffffffff)
            ops.append(record)
            if op.group(CS_GRP_RET):break
            if op.group(CS_GRP_JUMP):
                if op.mnemonic=='jmp'and op.operands[0].type==X86_OP_IMM:pc=op.operands[0].imm-base;continue
                break
            pc+=op.size
        rows.append(dict(name=name,rva=exports[name],instructions=ops))
    emit('installed-IMM-provider-analysis.json',dict(source_disk=str(disk),guest_path='/WINNT/SYSTEM32/IMM32.DLL',
        binary_sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),image_base=base,exports=rows,
        source_disk_parent_seal_preserved=True,disk_read_only=True,no_new_binary_copy=True,
        interpretation_requires_review_of_control_flow=True,not_a_claim_about_all_NT4_language_editions=True))
    print(json.dumps(rows),flush=True)

if __name__=='__main__':main()
