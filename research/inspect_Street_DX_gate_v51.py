"""Locate the original application's actual error check; never patch the gate."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_RET,CS_GRP_JUMP
from capstone.x86 import X86_OP_MEM

def main():
    source=ROOT.parent/'StreetChaves_1.5A/Chaves.exe';raw=source.read_bytes();image=pe(raw);base=image.OPTIONAL_HEADER.ImageBase
    assert hashlib.sha256(raw).hexdigest()==read(OUT/'StreetChaves-payload.json')['source_application_sha256']
    imports={entry.address:descriptor.dll.decode()+'!'+(entry.name.decode()if entry.name else '#'+str(entry.ordinal))for descriptor in image.DIRECTORY_ENTRY_IMPORT for entry in descriptor.imports}
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;matches=[]
    phrase=b'Necessary since DirectX 6.';position=0
    while True:
        position=raw.find(phrase,position)
        if position<0:break
        rva=image.get_rva_from_offset(position);address=base+rva;refs=[];needle=struct.pack('<I',address);at=0
        while True:
            at=raw.find(needle,at)
            if at<0:break
            if at and raw[at-1]in [0x68,*range(0xb8,0xc0)]:
                ref=image.get_rva_from_offset(at-1);instruction=next(md.disasm(raw[at-1:at+4],base+ref,count=1))
                assert instruction.size==5
                # The nearest standard frame prefix is a candidate start only;
                # retain bytes and do not call it a proved global function root.
                beginning=raw.rfind(bytes.fromhex('558bec'),max(0,at-1024),at)
                start=image.get_rva_from_offset(beginning)if beginning>=0 else ref
                ops=[]
                for op in md.disasm(image.get_data(start,ref-start+96),base+start):
                    item=dict(rva=op.address-base,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
                    if op.operands and op.operands[0].type==X86_OP_MEM and not op.operands[0].mem.base and not op.operands[0].mem.index:
                        item['import']=imports.get(op.operands[0].mem.disp&0xffffffff)
                    ops.append(item)
                refs.append(dict(reference_rva=ref,candidate_frame_start=start,instructions=ops))
            at+=1
        matches.append(dict(string_file_offset=position,string_rva=rva,literal_references=refs));position+=len(phrase)
    emit('Street-original-DirectX-check-static.json',dict(source_sha256=hashlib.sha256(raw).hexdigest(),
        diagnostic_string=phrase.decode(),matches=matches,source_not_modified=True,
        runtime_HRESULT_not_inferred_from_dialog_alone=True,interactive_desktop_limitation_retained=True,
        version_gate_not_patched_or_bypassed=True))
    print(json.dumps(matches),flush=True)

if __name__=='__main__':main()
