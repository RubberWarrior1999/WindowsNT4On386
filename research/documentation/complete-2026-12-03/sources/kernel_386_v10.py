"""v9 plus early private copies of user COW pages on a real 386.

The 386 cannot enforce supervisor write protection. Inline NT4 write probes
therefore bypass COW once a DLL data page has been faulted in for reading.
Wrap the native page-fault MmAccessFault call: after successful resolution,
ask that same manager to privately copy an admitted user COW page before
returning to the faulting instruction. Never edit page tables ourselves.
"""
from pathlib import Path
import sys,struct,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
OUT=ROOT/'kernel-386-v10';OUT.mkdir(exist_ok=True)
SOURCE=ROOT/'kernel-386-v9'
def align(x,a):return (x+a-1)//a*a
def build(name):
 source=SOURCE/name;data=source.read_bytes()
 m=json.loads((source.parent/(name+'.manifest.json')).read_text())
 assert hashlib.sha256(data).hexdigest()==m['output_sha256']
 p=pefile.PE(data=data);base=p.OPTIONAL_HEADER.ImageBase
 assert base==0x80100000
 ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
 pf=m['page_fault_entry'];cs=Cs(CS_ARCH_X86,CS_MODE_32)
 call=next(i for i in cs.disasm(p.get_data(pf,0x80),pf) if i.mnemonic=='call')
 assert call.size==5 and call.bytes[0]==0xe8
 mm=int(call.op_str,16)
 assert mm==0x2cb0a if name=='ntoskrnl.exe' else mm>0x20000
 last=p.sections[-1];retained=p.sections[-2]
 assert last.Name.rstrip(b'\0')==b'.reloc' and retained.Name.rstrip(b'\0')==b'.386fix'
 rva=last.VirtualAddress;assert rva==last.PointerToRawData
 # Frame/argument offsets reflect this wrapper's EBP, not the trap frame.
 # First preserve the native call exactly, including its status and arguments.
 asm=f'''push ebp; mov ebp,esp;
 push dword ptr [ebp+20]; push dword ptr [ebp+16];
 push dword ptr [ebp+12]; push dword ptr [ebp+8]; call {mm};
 push ebx; push ecx; push edx;
 call cow_pc; cow_pc: pop ebx; sub ebx,cow_pc;
 cmp byte ptr fs:[0x138],3; jne cow_done;
 cmp byte ptr [ebx+{ex['KeNumberProcessors']}],1; jne cow_done;
 test eax,eax; js cow_done;
 mov ecx,[ebp+12]; cmp ecx,0x10000; jb cow_done;
 cmp ecx,[ebx+{ex['MmUserProbeAddress']}]; jae cow_done;
 mov edx,ecx; shr edx,22; mov edx,[edx*4+0xc0300000];
 and edx,0x87; cmp edx,7; jne cow_done;
 shr ecx,10; and ecx,0x003ffffc; mov edx,[ecx+0xc0000000];
 and edx,0x207; cmp edx,0x205; jne cow_done;
 push dword ptr [ebp+20]; push dword ptr [ebp+16];
 push dword ptr [ebp+12]; push 1; call {mm};
 cow_done: pop edx; pop ecx; pop ebx; mov esp,ebp; pop ebp; ret 16'''
 code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
 decoded=list(cs.disasm(code,rva));assert sum(i.size for i in decoded)==len(code)
 assert not any(i.mnemonic in ['xadd','cmpxchg','cmpxchg8b','invlpg','bswap','cpuid'] for i in decoded)
 size=align(len(code),0x40);newreloc=rva+size
 reloc=data[last.PointerToRawData:last.PointerToRawData+last.SizeOfRawData]
 out=bytearray(data[:rva])+code+bytes(size-len(code))+reloc
 for field in ['Misc_VirtualSize','SizeOfRawData']:
  struct.pack_into('<I',out,retained.get_field_absolute_offset(field),newreloc-retained.VirtualAddress)
 for field in ['VirtualAddress','PointerToRawData']:
  struct.pack_into('<I',out,last.get_field_absolute_offset(field),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_field_absolute_offset('VirtualAddress'),newreloc)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+size)
 struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(newreloc+last.Misc_VirtualSize,0x40))
 off=p.get_offset_from_rva(call.address)
 assert out[off:off+5]==call.bytes
 out[off:off+5]=b'\xe8'+struct.pack('<i',rva-call.address-5)
 final=pefile.PE(data=out)
 struct.pack_into('<I',out,final.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),final.generate_checksum())
 assert pefile.PE(data=out).verify_checksum()
 m.update(output_sha256=hashlib.sha256(out).hexdigest(),
  relocation_rva=newreloc,shim_size=rva+len(code)-m['shim_rva'],
  cow_wrapper_rva=rva,cow_wrapper_size=len(code),cow_native_mm_rva=mm,
  cow_pf_call_rva=call.address,cow_original_call=call.bytes.hex(),
  cow_policy='On one 386, successful native page faults for present user COW pages resolve a private writable copy through native MmAccessFault before retrying, including originally read-only accesses.')
 m['scope']+=' '+m['cow_policy']
 (OUT/name).write_bytes(out)
 (OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2))
 (OUT/(name+'.shim.bin')).write_bytes(out[m['shim_rva']:m['shim_rva']+m['shim_size']])
 (OUT/(name+'.cow.asm')).write_text(asm)
 print(name,'COW wrapper',len(code),'bytes;',m['output_sha256'],flush=True)
if __name__=='__main__':
 for name in ['ntoskrnl.exe','ntkrnlmp.exe']:build(name)
