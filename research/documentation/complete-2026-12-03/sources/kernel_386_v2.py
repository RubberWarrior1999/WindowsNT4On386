"""Exact-image UP and MP NT4 kernel compatibility shims for one 386 CPU.
Missing 32-bit XADD/CMPXCHG and INVLPG are handled at the existing #UD trap.
Only original allowlisted instructions and writable resident RAM are admitted.
"""
from pathlib import Path
import sys,struct,hashlib,json
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
import kernel_stage1 as core
OUT=ROOT/'kernel-386-v2';OUT.mkdir(exist_ok=True)
CONFIGS={
 'ntoskrnl.exe':dict(sha='183a4fc39c70fd03e781debd290b64c28ffccab536b575de63855f3da2b04a59',hook=0x40b03,original='f6456c01742e',ret=0x3f844,fallback=0x40b37,fallthrough=0x40b09,gate=0xcd771),
 'ntkrnlmp.exe':dict(sha='19ee83afadc5ad87ca41a390e55718520236a136af94f011a245bfbc3382c55d',hook=0x43c09,original='f6456c01742f',ret=0x42928,fallback=0x43c3e,fallthrough=0x43c0f,gate=0xd1ae6)
}
def build(name):
 cfg=CONFIGS[name];data=(ROOT/'nt4alive-original'/name).read_bytes()
 assert hashlib.sha256(data).hexdigest()==cfg['sha']
 p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([0])
 assert p.get_data(cfg['hook'],6)==bytes.fromhex(cfg['original'])
 assert data[cfg['gate']:cfg['gate']+2]==b'\x75\x0f'
 assert data[cfg['gate']+5:cfg['gate']+12]==bytes.fromhex('68860300006a5d')
 items,rejected=core.collect(p);assert not rejected,rejected
 assert any(x['rva']==0x17712 for x in items) if name=='ntkrnlmp.exe' else True
 last=p.sections[-1];assert last.Name.rstrip(b'\0')==b'.reloc'
 assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment==0x40
 assert last.VirtualAddress==last.PointerToRawData
 retained=p.sections[-2];assert retained.Name.rstrip(b'\0')==b'.rsrc'
 assert retained.VirtualAddress+retained.SizeOfRawData==last.VirtualAddress
 # SETUPLDR trims the loaded image at the relocation directory. Put the
 # shim before that directory, extending a retained resource/code section,
 # then move unchanged relocation blocks to the new final section.
 reloc=data[last.PointerToRawData:last.PointerToRawData+last.SizeOfRawData]
 p.parse_data_directories([5])
 assert all(entry.rva<last.VirtualAddress for block in p.DIRECTORY_ENTRY_BASERELOC for entry in block.entries if entry.type)
 rva=last.VirtualAddress;core.RETURN=cfg['ret']
 asm=core.asm_for(p,rva,items)
 asm=asm.replace('test eax,1; jz original','test eax,1; jz original; test eax,2; jz original')
 asm=asm.replace('jz 0x40b37; jmp 0x40b09',f'jz {cfg["fallback"]}; jmp {cfg["fallthrough"]}')
 code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
 decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
 assert sum(x.size for x in decoded)==len(code)
 assert not any(x.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','cmpxchg8b','bswap','invlpg','cpuid'] for x in decoded)
 size=core.align(len(code),0x40);newreloc=rva+size
 out=bytearray(data[:rva])+code+bytes(size-len(code))+reloc
 struct.pack_into('<I',out,retained.get_field_absolute_offset('Misc_VirtualSize'),newreloc-retained.VirtualAddress)
 struct.pack_into('<I',out,retained.get_field_absolute_offset('SizeOfRawData'),newreloc-retained.PointerToRawData)
 struct.pack_into('<I',out,retained.get_field_absolute_offset('Characteristics'),(retained.Characteristics|0x68000020)&~0x02000000)
 out[retained.get_file_offset():retained.get_file_offset()+8]=b'.386fix\0'
 struct.pack_into('<I',out,last.get_field_absolute_offset('VirtualAddress'),newreloc)
 struct.pack_into('<I',out,last.get_field_absolute_offset('PointerToRawData'),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_field_absolute_offset('VirtualAddress'),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+size)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),core.align(newreloc+last.Misc_VirtualSize,0x40))
 off=p.get_offset_from_rva(cfg['hook']);out[off:off+6]=b'\xe9'+struct.pack('<i',rva-cfg['hook']-5)+b'\x90'
 out[cfg['gate']]=0xeb
 final=pefile.PE(data=bytes(out),fast_load=True)
 struct.pack_into('<I',out,final.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),final.generate_checksum())
 manifest={'name':name,'input_sha256':cfg['sha'],'output_sha256':hashlib.sha256(out).hexdigest(),
  'config':cfg,'shim_rva':rva,'shim_size':len(code),'relocation_rva':newreloc,'items':items,'rejected':rejected,
  'scope':'One 386 CPU, 32-bit kernel-only XADD/CMPXCHG and INVLPG. Resident writable supervisor RAM under 32 MiB. Other binaries, user mode, SMP and other instruction forms remain unsupported.'}
 (OUT/name).write_bytes(out);(OUT/(name+'.shim.bin')).write_bytes(code)
 (OUT/(name+'.shim.asm')).write_text(asm);(OUT/(name+'.manifest.json')).write_text(json.dumps(manifest,indent=2))
 print(name,len(items),'operations;',len(code),'shim bytes',flush=True)
 return manifest
if __name__=='__main__':
 for name in CONFIGS:build(name)
