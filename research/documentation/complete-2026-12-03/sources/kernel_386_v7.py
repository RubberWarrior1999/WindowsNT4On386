"""v6 plus native paging/COW retries for exact kernel and NTFS atomic sites."""
import json
import kernel_386_v6 as v6
v4=v6.v4;v2=v6.v2;core=v6.core
ROOT=v6.ROOT;OUT=ROOT/'kernel-386-v7';OUT.mkdir(exist_ok=True)
previous_asm=v4.combined_asm
EXTRA_DRIVER_ITEMS=[]
def combined_asm(p,rva,items):
 asm=previous_asm(p,rva,items)
 # User paths already have their own native page-fault dispatch. Change only
 # the kernel and NTFS paths, after exact instruction/operand validation.
 old='test eax,1; jz original'
 assert asm.count(old)==sum('memory' in x and x['op']!='invlpg' for x in items+v4.DRIVER_ITEMS+EXTRA_DRIVER_ITEMS)
 asm=asm.replace(old,'test eax,1; jz kernel_fault_absent; test eax,2; jz original')
 old='mov edx,eax; and edx,7; cmp edx,3; jne original'
 assert asm.count(old)==sum('memory' in x and x['op']!='invlpg' for x in items+v4.DRIVER_ITEMS+EXTRA_DRIVER_ITEMS)
 # A resident supervisor COW mapping must be resolved by NT, never written
 # directly. Plain read-only pages and user mappings retain the old fallback.
 new=('test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; '
      'cmp edx,3; je kernel_writable_{n}; cmp edx,1; jne original; '
      'test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_{n}:')
 for n in range(asm.count(old)):asm=asm.replace(old,new.format(n=n),1)
 pf=0x4210c if core.RETURN==0x3f844 else 0x45234
 paths=('kernel_fault_absent: mov dword ptr [ebp+0x64],2; jmp kernel_fault_dispatch; '
        'kernel_fault_cow: mov dword ptr [ebp+0x64],3; '
        f'kernel_fault_dispatch: mov cr2,edi; jmp {pf}')
 return asm.replace('\noriginal: ','\n'+paths+'\noriginal: ',1)
def main():
 v4.combined_asm=combined_asm;v6.OUT=OUT;v6.main()
 for name in v2.CONFIGS:
  path=OUT/(name+'.manifest.json');m=json.loads(path.read_text())
  m.update(kernel_native_paging_retries=True,kernel_absent_fault_error=2,kernel_cow_fault_error=3,
   scope=m['scope']+' Kernel and NTFS atomic operands on nonresident or supervisor COW pages use native kernel-mode page faults before retry, with no operand/register/flag changes.')
  path.write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
