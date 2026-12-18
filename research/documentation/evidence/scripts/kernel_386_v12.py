"""Retain v11 exactly and prepend a guarded VGA.DLL BSWAP dispatcher."""
from pathlib import Path
import sys,json,hashlib,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
import kernel_stage1 as core
OUT=ROOT/'kernel-386-v12';OUT.mkdir(exist_ok=True)
VGA=json.loads((ROOT/'reports/vga-386-analysis.json').read_text())
data=(ROOT/'reports/winsrv-analysis/vga.dll').read_bytes()
assert hashlib.sha256(data).hexdigest()==VGA['sha256'] and not VGA['other']
assert len(VGA['bswap'])==13 and any(x['rva']==0x7e26 for x in VGA['bswap'])
def align(n,a):return (n+a-1)//a*a
def build(name):
 source=ROOT/'kernel-386-v11'/name;data=source.read_bytes()
 m=json.loads((source.parent/(name+'.manifest.json')).read_text())
 assert hashlib.sha256(data).hexdigest()==m['output_sha256']
 p=pefile.PE(data=data);ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
 last=p.sections[-1];retained=p.sections[-2]
 assert last.Name.rstrip(b'\0')==b'.reloc' and retained.Name.rstrip(b'\0')==b'.386fix'
 rva=last.VirtualAddress;assert rva==last.PointerToRawData
 old=m['shim_rva'];head=m['module_list_rva'];cfg=m['config']
 asm=[f'cli; call anchor; anchor: pop ebx; sub ebx,{rva+6}',
  f'cmp word ptr [ebp+0x6c],8; jne {old}; cmp byte ptr fs:[0x138],3; jne {old}',
  f'cmp byte ptr [ebx+{ex["KeNumberProcessors"]}],1; jne {old}',
  f'lea esi,[ebx+{head}]; mov edi,[esi]; mov ecx,512',
  f'module_loop: cmp edi,esi; je {old}; test ecx,ecx; jz {old}; dec ecx',
  'mov eax,[ebp+0x68]; sub eax,[edi+0x18]; cmp eax,[edi+0x20]; jb module_found',
  'mov edi,[edi]; jmp module_loop',
  f'module_found: cmp word ptr [edi+0x2c],14; jne {old}; cmp dword ptr [edi+0x40],{VGA["checksum"]}; jne {old}',
  f'cmp dword ptr [edi+0x20],{align(VGA["image_size"],4096)}; jne {old}; mov esi,[edi+0x30]']
 name_bytes='vga.dll'.encode('utf-16le')
 for off in range(0,14,4):
  part=name_bytes[off:off+4];value=int.from_bytes(part,'little')
  if len(part)==4:asm.append(f'mov edx,[esi+{off}]; or edx,0x00200020; cmp edx,{value}; jne {old}')
  else:asm.append(f'mov dx,[esi+{off}]; or dx,0x20; cmp dx,{value}; jne {old}')
 for n,x in enumerate(VGA['bswap']):asm.append(f'cmp eax,{x["rva"]}; je swap{n}')
 asm.append(f'jmp {old}')
 for n,x in enumerate(VGA['bswap']):
  off=core.REG[x['dest_register']];opcode=int.from_bytes(bytes.fromhex(x['bytes']),'little')
  assert x['size']==2
  asm.append(f'swap{n}: mov esi,[ebp+0x68]; cmp word ptr [esi],{opcode}; jne {old}; '
   f'mov eax,[ebp+{off}]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+{off}],eax; '
   f'add dword ptr [ebp+0x68],2; jmp {cfg["ret"]}')
 asm='\n'.join(asm);code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
 decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
 assert sum(i.size for i in decoded)==len(code)
 assert not any(i.mnemonic in ['bswap','xadd','cmpxchg','cmpxchg8b','invlpg','cpuid'] for i in decoded)
 size=align(len(code),64);newreloc=rva+size
 reloc=data[rva:rva+last.SizeOfRawData]
 out=bytearray(data[:rva])+code+bytes(size-len(code))+reloc
 for field in ['Misc_VirtualSize','SizeOfRawData']:
  struct.pack_into('<I',out,retained.get_field_absolute_offset(field),newreloc-retained.VirtualAddress)
 for field in ['VirtualAddress','PointerToRawData']:
  struct.pack_into('<I',out,last.get_field_absolute_offset(field),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_field_absolute_offset('VirtualAddress'),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+size)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(newreloc+last.Misc_VirtualSize,64))
 off=p.get_offset_from_rva(cfg['hook']);assert out[off:off+6]==b'\xe9'+struct.pack('<i',old-cfg['hook']-5)+b'\x90'
 out[off:off+6]=b'\xe9'+struct.pack('<i',rva-cfg['hook']-5)+b'\x90'
 final=pefile.PE(data=out);struct.pack_into('<I',out,final.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),final.generate_checksum())
 assert pefile.PE(data=out).verify_checksum()
 assert out[m['shim_rva']:m['shim_rva']+m['shim_size']]==(source.parent/(name+'.shim.bin')).read_bytes()
 m.update(output_sha256=hashlib.sha256(out).hexdigest(),relocation_rva=newreloc,
  vga_dispatch_rva=rva,vga_dispatch_size=len(code),vga_sha256=VGA['sha256'],
  vga_checksum=VGA['checksum'],vga_loaded_size=align(VGA['image_size'],4096),vga_items=VGA['bswap'],
  previous_kernel_sha256=hashlib.sha256(data).hexdigest(),previous_shim_preserved=True)
 m['scope']+=' Thirteen exact VGA.DLL BSWAP sites with dynamic module name, checksum, size, RVA and byte guards.'
 (OUT/name).write_bytes(out);(OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2))
 (OUT/(name+'.shim.bin')).write_bytes(out[m['shim_rva']:m['shim_rva']+m['shim_size']])
 (OUT/(name+'.vga.bin')).write_bytes(code);(OUT/(name+'.vga.asm')).write_text(asm)
 print(name,len(code),'VGA dispatcher bytes',m['output_sha256'],flush=True)
if __name__=='__main__':
 for name in ['ntoskrnl.exe','ntkrnlmp.exe']:build(name)
