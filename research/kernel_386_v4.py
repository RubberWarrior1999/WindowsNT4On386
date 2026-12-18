"""v3b plus exact-image NTFS XADD support using the live module list."""
import hashlib,json,re
import kernel_386_v3 as v3
import kernel_386_v2 as v2
import kernel_stage1 as core
import pefile
ROOT=v2.ROOT;OUT=ROOT/'kernel-386-v4';OUT.mkdir(exist_ok=True)
DRIVER_SHA='e574e3ef0a00f8a2a742aa33c88df558a7e854d8d2126076d39841700c2dfebc'
driver_data=(ROOT/'nt4alive-original/ntfs.sys').read_bytes()
assert hashlib.sha256(driver_data).hexdigest()==DRIVER_SHA
driver=pefile.PE(data=driver_data)
DRIVER_ITEMS,rejected=core.collect(driver)
assert not rejected and len(DRIVER_ITEMS)==62
assert all(x['op']=='xadd' and x.get('memory',{}).get('base') for x in DRIVER_ITEMS)
MODULE_HEAD={'ntoskrnl.exe':0x51920,'ntkrnlmp.exe':0x554e0}

def combined_asm(p,rva,items):
 asm=v3.combined_asm(p,rva,items)
 is_up=core.RETURN==0x3f844
 head=MODULE_HEAD['ntoskrnl.exe' if is_up else 'ntkrnlmp.exe']
 proof=0x7a450 if is_up else 0x7e216
 assert p.get_data(proof+1 if not is_up else proof+2,4)==(0x80100000+head).to_bytes(4,'little')
 # A module-list traversal in the native Mm routine establishes these field
 # offsets. Entries are nonpaged; CLI and the single CPU guard prevent
 # concurrent mutation. Bound traversal even for an inconsistent list.
 lookup=[f'driver_entry: lea esi,[ebx+{head}]; mov edi,[esi]; mov ecx,256',
  'driver_loop: cmp edi,esi; je original; test ecx,ecx; jz original; dec ecx',
  'mov edx,[edi+0x18]; mov eax,[ebp+0x68]; sub eax,edx; cmp eax,[edi+0x20]; jb driver_found',
  'mov edi,[edi]; jmp driver_loop',
  f'driver_found: cmp word ptr [edi+0x2c],16; jne original; cmp dword ptr [edi+0x40],{driver.OPTIONAL_HEADER.CheckSum}; jne original',
  'mov esi,[edi+0x30]']
 for off in range(0,16,4):
  word=int.from_bytes('ntfs.sys'.encode('utf-16le')[off:off+4],'little')
  lookup.append(f'mov edx,[esi+{off}]; or edx,0x00200020; cmp edx,{word}; jne original')
 body=v3.original_asm(p,rva,DRIVER_ITEMS).splitlines()[5:-1]
 body='\n'.join(body)
 body=re.sub(r'\b(h|ram|failed|flags)(\d+)\b',r'driver_\1\2',body)
 assert 'jmp original\nh0:' in asm
 asm=asm.replace('jmp original\nh0:','jmp driver_entry\nh0:',1)
 assert '\noriginal: ' in asm
 return asm.replace('\noriginal: ','\n'+'\n'.join(lookup)+'\n'+body+'\noriginal: ',1)

def main():
 core.asm_for=combined_asm;v2.OUT=OUT
 for name in v2.CONFIGS:
  m=v2.build(name)
  m.update(user_items=v3.USER_ITEMS,ntdll_base=v3.NTBASE,ntdll_sha256=v3.NTDLL_SHA,
   page_fault_entry=0x4210c if name=='ntoskrnl.exe' else 0x45234,
   driver_items=DRIVER_ITEMS,driver_sha256=DRIVER_SHA,
   driver_checksum=driver.OPTIONAL_HEADER.CheckSum,module_list_rva=MODULE_HEAD[name])
  m['scope']='One 386 CPU: original kernel instructions, seven NTDLL user-mode atomic sites with native COW/paging retries, and 62 NTFS XADD sites. NTFS is located dynamically in the loaded-module list and checked by basename, checksum, instruction RVA and exact bytes. Other images remain unsupported.'
  (OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
