"""Extend the proven NT4 kernel shim to seven exact NTDLL user-mode sites.

Single CPU, resident writable user pages only. Interrupts stay disabled throughout
the atomic operation. Every other exception retains NT's original #UD handler.
"""
from pathlib import Path
import copy,hashlib,json,re
import kernel_386_v2 as v2
import kernel_stage1 as core
import pefile
ROOT=v2.ROOT
OUT=ROOT/'kernel-386-v3b';OUT.mkdir(exist_ok=True)
NTBASE=0x77f60000
NTDLL_SHA='5f8acc0f94fcf53e0a512117f926013d98a78d00df2778f982f0d250c2d025d9'
ntdata=(ROOT/'nt4alive-original/ntdll.dll').read_bytes()
assert hashlib.sha256(ntdata).hexdigest()==NTDLL_SHA
nt=pefile.PE(data=ntdata)
assert nt.OPTIONAL_HEADER.ImageBase==NTBASE
USER_ITEMS,rejected=core.collect(nt)
assert not rejected and len(USER_ITEMS)==7
assert any(x['rva']==0x7716 and x['bytes']=='f00fb15104' for x in USER_ITEMS)
original_asm=core.asm_for

def combined_asm(p,rva,items):
 ex={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
 # Reuse NT's complete page-fault handler with the existing KTRAP_FRAME.
 # Its prologue constructs the same frame as #UD. At this entry it reads CR2,
 # enables interrupts, and calls the native fault manager with UserMode and
 # the trap frame. Successful paging returns through IRET to the same EIP,
 # which retries #UD with a writable page. No atomic data is changed first.
 pfentry=0x4210c if core.RETURN==0x3f844 else 0x45234
 assert p.get_data(pfentry,5)==bytes.fromhex('0f20d7803d')
 kernel=original_asm(p,rva,items).splitlines()
 # Shared CPU guards run before either privilege-specific dispatch.
 prefix=[kernel[0],kernel[2],kernel[3],
         'cmp word ptr [ebp+0x6c],8; je kernel_entry',
         'cmp word ptr [ebp+0x6c],0x1b; jne original; jmp user_entry',
         'kernel_entry: '+kernel[4]]
 kernel_body=kernel[5:-1]
 user_items=copy.deepcopy(USER_ITEMS)
 for x in user_items:x['rva']=(x.get('image_base',NTBASE)+x['rva']-0x80100000)&0xffffffff
 user=original_asm(p,rva,user_items).splitlines()[4:-1]
 user[0]='user_entry: '+user[0]
 asm='\n'.join(user)
 asm=re.sub(r'\b(h|ram|failed|flags)(\d+)\b',r'user_\1\2',asm)
 # User ESP is explicitly saved by the privilege-changing exception frame.
 asm=asm.replace('lea eax,[ebp+0x74]','mov eax,[ebp+0x74]')
 asm=asm.replace('cmp edi,0x80000000; jb original',
  f'cmp edi,0x10000; jb original; cmp edi,[ebx+{ex["MmUserProbeAddress"]}]; jae original')
 # Both levels must admit user writes. The data must already be resident;
 # otherwise fall back rather than dereference an unvalidated user pointer.
 asm=asm.replace('test eax,1; jz original',
  'test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original')
 for k in range(len(USER_ITEMS)):
  # Restrict repair of resident read-only pages to user COW PTEs (bit 9).
  old='and edx,7; cmp edx,3; jne original'
  new=(f'and edx,7; cmp edx,7; je user_writable{k}; '
       'test eax,1; jz user_fault_absent; cmp edx,5; jne original; '
       'test eax,0x200; jnz user_fault_cow; jmp original; '
       f'user_writable{k}:')
  assert old in asm
  asm=asm.replace(old,new,1)
 # Check the instruction-fetch mapping before validating its exact bytes.
 fetch=('mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; '
        'mov edx,eax; and edx,5; cmp edx,5; jne original; '
        'test eax,0x80; jnz original; '
        'mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; '
        'and eax,5; cmp eax,5; jne original')
 asm=asm.replace('mov esi,[ebp+0x68]','mov esi,[ebp+0x68]; '+fetch)
 # No admitted NTDLL instruction crosses its instruction-fetch page.
 assert all((x.get('image_base',NTBASE)+x['rva'])%4096+x['size']<=4096 for x in USER_ITEMS)
 fault_paths=(f'user_fault_cow: mov dword ptr [ebp+0x64],7; jmp user_fault_dispatch; '
              'user_fault_absent: mov dword ptr [ebp+0x64],6; '
              f'user_fault_dispatch: mov cr2,edi; jmp {pfentry}')
 return '\n'.join(prefix+kernel_body+[asm,fault_paths,kernel[-1]])

def main():
 core.asm_for=combined_asm
 v2.OUT=OUT
 for name in v2.CONFIGS:
  manifest=v2.build(name)
  manifest['user_items']=USER_ITEMS
  manifest['ntdll_base']=NTBASE
  manifest['ntdll_sha256']=NTDLL_SHA
  manifest['page_fault_entry']=0x4210c if name=='ntoskrnl.exe' else 0x45234
  manifest['scope']='One 386 CPU, original kernel operations plus seven exact NTDLL user-mode XADD/CMPXCHG sites. Validates user permissions at both paging levels and keeps interrupts disabled for atomicity. User COW and nonresident operands go through the native NT page-fault handler before retrying. Other user images remain unsupported.'
  (OUT/(name+'.manifest.json')).write_text(json.dumps(manifest,indent=2))
if __name__=='__main__':main()
