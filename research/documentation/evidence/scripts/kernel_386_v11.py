"""v10 plus exact kernel/driver atomics on validated user RAM operands."""
import json,re
import kernel_386_v9 as v9
import kernel_386_v10 as cow
ROOT=v9.ROOT;OUT=ROOT/'kernel-386-v11';OUT.mkdir(exist_ok=True)
STAGE=ROOT/'kernel-386-v11-base';STAGE.mkdir(exist_ok=True)
v7=v9.v8.v7;previous=v7.combined_asm

def combined_asm(p,rva,items):
 asm=previous(p,rva,items)
 ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
 count=sum('memory' in x and x['op']!='invlpg' for x in items+v7.v4.DRIVER_ITEMS+v7.EXTRA_DRIVER_ITEMS)
 old='cmp edi,0x80000000; jb original'
 assert asm.count(old)==count
 for n in range(count):
  replacement=(f'cmp edi,0x80000000; jae admitted_address_{n}; '
    f'cmp edi,0x10000; jb original; cmp edi,[ebx+{ex["MmUserProbeAddress"]}]; jae original; admitted_address_{n}:')
  asm=asm.replace(old,replacement,1)
 old='mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original'
 assert asm.count(old)==count
 parts=asm.split(old);asm=parts[0]
 for n,part in enumerate(parts[1:]):
  replacement=old+(f'; cmp edi,0x80000000; jae admitted_pde_{n}; '
    f'mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_{n}:')
  asm+=replacement+part
 # At a low address, require a user PTE. At a kernel address, retain the
 # supervisor-only policy. Native paging resolves missing/COW operands.
 pattern=r'test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_(\d+); cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_\1:'
 def permissions(match):
  n=match.group(1)
  return ('test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; '
   f'cmp edi,0x80000000; jae supervisor_operand_{n}; cmp edx,7; je kernel_writable_{n}; '
   f'cmp edx,5; jne original; jmp operand_cow_{n}; supervisor_operand_{n}: '
   f'cmp edx,3; je kernel_writable_{n}; cmp edx,1; jne original; operand_cow_{n}: '
   f'test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_{n}:')
 asm,n=re.subn(pattern,permissions,asm);assert n==count
 return asm

if __name__=='__main__':
 v7.combined_asm=combined_asm;v9.OUT=STAGE;v9.main()
 cow.SOURCE=STAGE;cow.OUT=OUT
 for name in v9.v2.CONFIGS:
  cow.build(name)
  path=OUT/(name+'.manifest.json');m=json.loads(path.read_text())
  m['kernel_validated_user_operands']=True
  m['scope']+=' Exact kernel/NTFS/WIN32K atomic sites also admit user RAM operands within probe bounds, with user permissions at both paging levels, native kernel-mode paging/COW retries and all original byte/CPU/module/flags guards.'
  path.write_text(json.dumps(m,indent=2))
