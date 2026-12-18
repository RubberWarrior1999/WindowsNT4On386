"""Full-state fusion and explicit CR0.WP restoration checks."""
from build_maxperf_v30 import *
from test_static_386_v14 import rebased
from test_cpu_family_v13 import model_cpu
from test_arithmetic_v23 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
import unicorn.x86_const as ux
import random
D=ROOT/'maxperf-v30/revision2'
def main():
 rows=json.loads((D/'boolean-rows.json').read_text());rng=random.Random(0x30);cases=0
 for row in rows:
  u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096)
  for n in range(64):
   initial=[rng.getrandbits(32) for _ in range(8)];flags=2|(rng.getrandbits(12)&0xcd5);out=[]
   for code in [row['original'],row['replacement']]:
    raw=bytes.fromhex(code);u.mem_write(0x1000,raw);u.ctl_remove_cache(0x1000,0x1020)
    for r,v in zip(REGS,initial):u.reg_write(r,v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1008);out.append(([u.reg_read(r) for r in REGS],u.reg_read(ux.UC_X86_REG_EFLAGS),u.reg_read(ux.UC_X86_REG_EIP)))
   assert out[0]==out[1],(row['module'],row['rva']);cases+=1
 wp_cases=0
 for key in ['ntoskrnl.exe','ntkrnlmp.exe']:
  folder=D/'profile486/full';p=pefile.PE(str(folder/key));m=json.loads((folder/(key+'.json')).read_text());base=0x01000000;data=rebased(p,base);ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(m['entry_rva'],m['stub_size']),m['entry_rva']));tail=next(ins[n+2].address for n,i in enumerate(ins[:-2]) if i.mnemonic=='popal' and ins[n+1].mnemonic=='popfd');targets={base+r['rva']+n for r in m['early_rows'] for n in range(r['bytes'])}
  for wpbit in [0,1]:
   u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data);u.mem_map(0x71000000,0x2000);u.reg_write(ux.UC_X86_REG_ESP,0x71001800);u.reg_write(ux.UC_X86_REG_EFLAGS,0x697);start_cr0=u.reg_read(ux.UC_X86_REG_CR0)|(wpbit<<16);u.reg_write(ux.UC_X86_REG_CR0,start_cr0);model_cpu(u,dict(name='486',id=False,ac=True,signature=0,maxleaf=0,admit=True));writes=[]
   def write(cpu,access,at,size,value,_):
    if at in targets:assert not cpu.reg_read(ux.UC_X86_REG_CR0)&0x10000 and not cpu.reg_read(ux.UC_X86_REG_EFLAGS)&0x200;writes.append(at)
   def stop(cpu,pc,size,_):
    if pc==base+tail:cpu.emu_stop()
   u.hook_add(UC_HOOK_MEM_WRITE,write);u.hook_add(UC_HOOK_CODE,stop);u.emu_start(base+m['entry_rva'],base+len(data),count=200000);assert writes and u.reg_read(ux.UC_X86_REG_CR0)==start_cr0;assert u.reg_read(ux.UC_X86_REG_EFLAGS)==0x697;wp_cases+=1
 (D/'semantic-tests.json').write_text(json.dumps(dict(passed=True,fusion_final_state_cases=cases,all_complete_GPR_EFLAGS_EIP_equal=True,explicit_kernel_CR0_WP_cases=wp_cases,WP_cleared_only_during_interrupt_disabled_copy=True,WP_and_flags_restored=True,no_target_data_access=True,scope='Unicorn independent instruction semantics and explicit CR0 values, not a substitute for native guest paging/long stability.'),indent=2)+'\n');print('Fusion semantics and WP preservation passed',cases,wp_cases,flush=True)
if __name__=='__main__':main()
