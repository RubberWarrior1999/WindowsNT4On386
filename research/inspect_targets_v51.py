"""Answer source binding and local-application availability decisions, without scanning new candidates."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM

def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[]
    for name,target,start,end in [('shell32.dll',0x2904,0x2870,0x2a08),('gdi32.dll',0x16d32,0x16cb0,0x16dd0),('comdlg32.dll',0xba9d,0xba30,0xbb20)]:
        path=REF/'consumer-images'/name
        if not path.exists():path=REF/'sources'/name
        raw=path.read_bytes();image=pe(raw);base=image.OPTIONAL_HEADER.ImageBase
        ins=[];refs=[]
        for section in image.sections:
            if not section.Characteristics&0x20000000:continue
            for op in md.disasm(section.get_data(),section.VirtualAddress):
                for operand in op.operands:
                    if operand.type==X86_OP_IMM and (operand.imm in [base+target,base+0x2997,target,0x2997]):
                        refs.append(dict(rva=op.address,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str,kind='decoded immediate, requires CFG validation'))
        for op in md.disasm(image.get_data(start,end-start),start):
            ins.append(dict(rva=op.address,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str))
        entry=dict(module=name,source=str(path),sha256=sha(path),base=base,target=target,instructions=ins,immediate_references=refs)
        if name=='shell32.dll':
            entry['vtables']=[dict(rva=r,pointers=list(struct.unpack('<12I',image.get_data(r,48))))for r in [0x83680,0x836b8,0x836c8]]
            # Absolute function pointer references are evidence, not inferred ownership.
            entry['constructor_absolute_pointer_offsets']=[i for i in range(len(raw)-3)if raw[i:i+4]==struct.pack('<I',base+0x2997)]
        rows.append(entry)
        print('\n',name,hex(target),flush=True)
        for i in ins:print(hex(i['rva']),i['bytes'],i['asm'])
        print('References',refs)
    emit('target-source-contexts.json',dict(rows=rows,decision='Bind whole-function and real object factory tests before candidate admission'))
    path=ROOT.parent/'StreetChaves_1.5A/Chaves.exe';image=pe(path.read_bytes())
    imports=[dict(dll=d.dll.decode(),names=[i.name.decode()if i.name else '#'+str(i.ordinal)for i in d.imports])for d in image.DIRECTORY_ENTRY_IMPORT]
    assets={name:dict(files=len(list((path.parent/name).glob('*'))),bytes=sum(p.stat().st_size for p in(path.parent/name).glob('*')if p.is_file()))for name in ['Animacoes','Cenarios','Efeitos','Falas','Lutadores','Musicas','Rostos','Sons']}
    record=dict(path=str(path),sha256=sha(path),bytes=path.stat().st_size,
        subsystem=image.OPTIONAL_HEADER.Subsystem,OS=[image.OPTIONAL_HEADER.MajorOperatingSystemVersion,image.OPTIONAL_HEADER.MinorOperatingSystemVersion],
        subsystem_version=[image.OPTIONAL_HEADER.MajorSubsystemVersion,image.OPTIONAL_HEADER.MinorSubsystemVersion],
        imports=imports,assets=assets,downloaded=False,executed=False,
        decision='Check imported API/DirectX interface compatibility against retained NT4 files before attempting execution')
    emit('StreetChaves-local-prerequisites.json',record)
    print('Street Chaves',json.dumps(record),flush=True)

if __name__=='__main__':main()
