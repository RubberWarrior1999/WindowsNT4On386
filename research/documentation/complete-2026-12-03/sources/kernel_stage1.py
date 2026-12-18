"""Experimental NT4 kernel-only 386 #UD shim. No user-mode or driver support.

Exact-image instruction allowlist. Only 32-bit flat kernel operations on resident
writable RAM are admitted. Unhandled instructions retain NT's original handler.
"""
from pathlib import Path
import sys,struct,hashlib,json
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_MEM
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
OUT=ROOT/'candidate-stage1';OUT.mkdir(exist_ok=True)
EXPECTED='183a4fc39c70fd03e781debd290b64c28ffccab536b575de63855f3da2b04a59'
HOOK=0x40b03;ORIGINAL=bytes.fromhex('f6456c01742e');RETURN=0x3f844
REG={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}
FLAGMASK=0x8d5
def align(x,a):return (x+a-1)//a*a

def collect(p):
 md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True;items=[];rejected=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  for i in md.disasm(sec.get_data(),sec.VirtualAddress):
   m=i.mnemonic.removeprefix('lock ')
   if m not in ['xadd','cmpxchg','invlpg']:continue
   item={'rva':i.address,'size':i.size,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str,'op':m}
   try:
    if m!='invlpg':
     assert len(i.operands)==2 and all(o.size==4 for o in i.operands)
     assert i.operands[1].type==X86_OP_REG
     item['source_register']=i.reg_name(i.operands[1].reg);assert item['source_register'] in REG
     op=i.operands[0]
     if op.type==X86_OP_REG:
      item['dest_register']=i.reg_name(op.reg);assert item['dest_register'] in REG
     else:
      assert op.type==X86_OP_MEM and not op.mem.segment
      item['memory']={'base':i.reg_name(op.mem.base) if op.mem.base else '', 'index':i.reg_name(op.mem.index) if op.mem.index else '', 'scale':op.mem.scale,'displacement':op.mem.disp}
      for n in [item['memory']['base'],item['memory']['index']]:assert not n or n in REG or n=='esp'
     assert not any(x in i.prefix for x in [0x66,0x67,0xf2,0xf3])
   except (AssertionError,AttributeError):rejected.append(item);continue
   items.append(item)
 return items,rejected

def asm_for(p,rva,items):
 ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
 asm=[f'cli; call anchor; anchor: pop ebx; sub ebx, {rva+6}',
      'cmp word ptr [ebp+0x6c], 8; jne original',
      'cmp byte ptr fs:[0x138], 3; jne original',
      f'cmp byte ptr [ebx+{ex["KeNumberProcessors"]}], 1; ja original',
      'mov eax, [ebp+0x68]; sub eax, ebx']
 for k,x in enumerate(items):asm.append(f'cmp eax,{x["rva"]}; je h{k}')
 asm.append('jmp original')
 def saved(reg,dest):
  return f'lea {dest},[ebp+0x74]' if reg=='esp' else f'mov {dest},[ebp+{REG[reg]}]'
 for k,x in enumerate(items):
  asm.append(f'h{k}: mov esi,[ebp+0x68]')
  b=bytes.fromhex(x['bytes']);o=0
  while o<len(b):
   n=4 if len(b)-o>=4 else 2 if len(b)-o>=2 else 1
   typ={1:'byte',2:'word',4:'dword'}[n]
   asm.append(f'cmp {typ} ptr [esi+{o}],{int.from_bytes(b[o:o+n],"little")}; jne original');o+=n
  if x['op']=='invlpg':
   asm.extend(['cli','mov eax,cr3','mov cr3,eax',f'add dword ptr [ebp+0x68],{x["size"]}',f'jmp {RETURN}']);continue
  if 'dest_register' in x:asm.append(f'lea edi,[ebp+{REG[x["dest_register"]]}]')
  else:
   m=x['memory'];asm.append(f'mov edi,{m["displacement"]&0xffffffff}')
   if m['base']:asm.extend([saved(m['base'],'eax'),'add edi,eax'])
   if m['index']:asm.extend([saved(m['index'],'eax'),f'shl eax,{ {1:0,2:1,4:2,8:3}[m["scale"]] }','add edi,eax'])
   # No dereference before admission. Single page, supervisor mapping, RAM only.
   asm.extend(['cmp edi,0x80000000; jb original',
     'mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original',
     'mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original',
     'test eax,0x80; jnz original',
     'mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]',
     'mov edx,eax; and edx,7; cmp edx,3; jne original',
     'and eax,0xfffff000; cmp eax,0x2000000; jae original',
     f'cmp eax,0xa0000; jb ram{k}; cmp eax,0x100000; jb original; ram{k}:'])
  asm.append('cli')
  src=REG[x['source_register']]
  if x['op']=='xadd':
   asm.extend(['mov eax,[edi]','mov edx,eax',f'add edx,[ebp+{src}]','pushfd; pop ecx',
               f'mov [ebp+{src}],eax','mov [edi],edx'])
  else:
   asm.extend(['mov eax,[ebp+0x44]','cmp eax,[edi]','pushfd; pop ecx',f'jne failed{k}',
               f'mov edx,[ebp+{src}]','mov [edi],edx',f'jmp flags{k}',
               f'failed{k}: mov eax,[edi]; mov [ebp+0x44],eax',f'flags{k}:'])
  asm.extend([f'and ecx,{FLAGMASK}',f'and dword ptr [ebp+0x70],{(~FLAGMASK)&0xffffffff}',
              'or [ebp+0x70],ecx',f'add dword ptr [ebp+0x68],{x["size"]}',f'jmp {RETURN}'])
 asm.extend(['original: test byte ptr [ebp+0x6c],1; jz 0x40b37; jmp 0x40b09'])
 return '\n'.join(asm)

def build():
 data=(ROOT/'nt4alive-original/ntoskrnl.exe').read_bytes();assert hashlib.sha256(data).hexdigest()==EXPECTED
 p=pefile.PE(data=data);assert p.get_data(HOOK,6)==ORIGINAL
 items,rejected=collect(p)
 # This NT4 image has 64-byte section alignment and no spare section header.
 # Keep all existing RVAs and raw offsets; retain and extend the final .reloc
 # section beyond the original file, leaving the relocation directory intact.
 last=p.sections[-1]
 assert last.Name.rstrip(b'\0')==b'.reloc'
 assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment==0x40
 assert last.VirtualAddress==last.PointerToRawData
 raw=align(len(data),p.OPTIONAL_HEADER.FileAlignment);rva=raw
 asm=asm_for(p,rva,items);code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
 md=Cs(CS_ARCH_X86,CS_MODE_32)
 decoded=list(md.disasm(code,rva));assert sum(i.size for i in decoded)==len(code)
 assert not any(i.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','cmpxchg8b','bswap','invlpg','cpuid'] for i in decoded)
 size=align(len(code),p.OPTIONAL_HEADER.FileAlignment)
 out=bytearray(data);out.extend(bytes(raw+size-len(out)));out[raw:raw+len(code)]=code
 struct.pack_into('<I',out,last.get_field_absolute_offset('Misc_VirtualSize'),rva+len(code)-last.VirtualAddress)
 struct.pack_into('<I',out,last.get_field_absolute_offset('SizeOfRawData'),raw+size-last.PointerToRawData)
 struct.pack_into('<I',out,last.get_field_absolute_offset('Characteristics'),(last.Characteristics|0x68000020)&~0x02000000)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+size)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(rva+len(code),p.OPTIONAL_HEADER.SectionAlignment))
 off=p.get_offset_from_rva(HOOK);out[off:off+6]=b'\xe9'+struct.pack('<i',rva-HOOK-5)+b'\x90'
 final=pefile.PE(data=bytes(out));struct.pack_into('<I',out,final.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),final.generate_checksum())
 manifest={'input_sha256':EXPECTED,'output_sha256':hashlib.sha256(out).hexdigest(),'hook_rva':HOOK,'hook_original':ORIGINAL.hex(),'return_rva':RETURN,'shim_rva':rva,'shim_size':len(code),'items':items,'rejected':rejected,'scope':'Kernel-only exact-image UP family-3, 32-bit XADD/CMPXCHG and INVLPG. Resident writable supervisor RAM under 32 MiB; user mode and other images excluded. No full boot claim.'}
 (OUT/'ntoskrnl.exe').write_bytes(out);(OUT/'shim.bin').write_bytes(code);(OUT/'shim.asm').write_text(asm);(OUT/'patch-manifest.json').write_text(json.dumps(manifest,indent=2))
 print('Shim bytes',len(code),'instructions admitted',len(items),'rejected',len(rejected))
 return bytes(out),manifest
if __name__=='__main__':build()
