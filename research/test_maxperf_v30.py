"""Profile selection, permissions, init serialization, CR0.WP and failure closure."""
from build_maxperf_v30 import *
import test_arithmetic_gate_v23 as gates
import test_optimization_v24 as retained
from test_cpu_family_v13 import PROFILES,model_cpu
from test_static_386_v14 import rebased
from test_arithmetic_v23 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_INTR,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_ALL
import unicorn.x86_const as ux
D=ROOT/'maxperf-v30/revision2'
def profiles(profile):
 out=[]
 for old in PROFILES:
  q=dict(old)
  if profile=='486':q['admit']=q['ac'] and (not q['id'] or q['maxleaf']>=1 and q['signature']&0xf00==0x400)
  out.append(q)
 return out

def concurrent_user(key,m,folder,profile,failure=None):
 p=pefile.PE(str(folder/key));base=0x01000000;data=rebased(p,base);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data);u.mem_map(0x71000000,0x10000);model_cpu(u,profile);protect={};calls=[];terminated=[]
 for r in m['early_rows']:protect[(base+r['rva'])&~4095]=0x20
 for page in protect:u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_EXEC)
 ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(m['entry_rva'],m['stub_size']),m['entry_rva']));tail=next(ins[n+2].address for n,x in enumerate(ins[:-2]) if x.mnemonic=='popal' and ins[n+1].mnemonic=='popfd');active=[0];finished=set()
 def code(cpu,pc,size,_):
  if pc==base+tail:finished.add(active[0]);cpu.emu_stop()
 def syscall(cpu,number,_):
  assert number==0x2e;ident=cpu.reg_read(ux.UC_X86_REG_EAX);args=cpu.reg_read(ux.UC_X86_REG_EDX)
  if ident==m['syscall_ids']['NtProtectVirtualMemory']:
   proc,addrp,sizep,prot,oldp=struct.unpack('<5I',cpu.mem_read(args,20));addr=int.from_bytes(cpu.mem_read(addrp,4),'little');assert proc==0xffffffff;old=protect[addr];calls.append((active[0],prot,addr));fail=(failure=='protect' and prot==0x80) or (failure=='restore' and prot!=0x80)
   if not fail:cpu.mem_write(oldp,struct.pack('<I',old));protect[addr]=prot;cpu.mem_protect(addr,4096,UC_PROT_ALL if prot==0x80 else UC_PROT_READ|UC_PROT_EXEC)
   cpu.reg_write(ux.UC_X86_REG_EAX,0xc0000045 if fail else 0)
  elif ident==m['syscall_ids']['NtFlushInstructionCache']:cpu.reg_write(ux.UC_X86_REG_EAX,0)
  elif ident==m['syscall_ids']['NtTerminateProcess']:
   proc,status=struct.unpack('<2I',cpu.mem_read(args,8));assert proc==0xffffffff and status==0xc0000045;terminated.append(active[0]);cpu.emu_stop()
  else:raise AssertionError(ident)
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_INTR,syscall);contexts=[];initials=[]
 for thread in range(3):
  initial=[0x12340000+thread*0x100+n for n in range(8)];initial[-1]=0x71002000+thread*0x3000
  for r,v in zip(REGS,initial):u.reg_write(r,v)
  u.reg_write(ux.UC_X86_REG_EFLAGS,0x697);u.reg_write(ux.UC_X86_REG_EIP,base+m['entry_rva']);contexts.append(u.context_save());initials.append(initial)
 for tick in range(100000):
  if len(finished)==3 or terminated:break
  thread=tick%3
  if thread in finished:continue
  active[0]=thread;u.context_restore(contexts[thread]);u.emu_start(u.reg_read(ux.UC_X86_REG_EIP),base+len(data),count=17);contexts[thread]=u.context_save()
 else:raise AssertionError('Initializer concurrency did not complete')
 state,count,lock=struct.unpack('<III',u.mem_read(base+m['state_rva'],4)+u.mem_read(base+m['state_rva']+8,4)+u.mem_read(base+m['state_rva']+32,4))
 if failure=='restore':assert terminated and state==0 and not finished;return
 assert not terminated and state==1 and lock==0 and len(finished)==3
 assert count==(0 if failure=='protect' else len(m['early_rows']))
 assert all(value==0x20 for value in protect.values())
 for thread in range(3):
  u.context_restore(contexts[thread]);assert [u.reg_read(r) for r in REGS]==initials[thread] and u.reg_read(ux.UC_X86_REG_EFLAGS)==0x697
 for r in m['early_rows']:assert bytes(u.mem_read(base+r['rva'],r['bytes']))==(bytes.fromhex(r['original']) if failure else bytes.fromhex(r['replacement']))
 if not failure:assert len(calls)==2*len(protect),'Only one initializer may change page permissions'

def main():
 count=0;concurrency=0;wp=0
 for profile in ['386','486']:
  folder=D/('profile'+profile)/'full';gates.GATED=folder;retained.DEST=D/('profile'+profile)
  pp=profiles(profile)
  for f in sorted(folder.glob('*.json')):
   m=json.loads(f.read_text())
   if not m.get('sites'):continue
   key=m['module']
   for cpu in pp:
    if m['user_image']:
     for base in [0x01000000,0x31000000]:
      for flags in [0x202,0x697,0xa47]:gates.trial(key,m,m['early_rows'],cpu,base,flags);count+=1
    else:retained.gate_trial(key,m,cpu);count+=1
   if m['user_image']:
    cpu=next(q for q in pp if q['admit'])
    for mode in [None,'protect','restore']:concurrent_user(key,m,folder,cpu,mode);concurrency+=1
   print(profile,key,'profile and concurrency tests passed',flush=True)
  # Kernel WP guard contains a save, clear and restore around the patch path.
  if profile=='486':
   for key in ['ntoskrnl.exe','ntkrnlmp.exe']:
    m=json.loads((folder/(key+'.json')).read_text());assert m['kernel_WP_guard'];assert 'and eax,0xfffeffff;mov cr0,eax;' in m['asm'] and 'mov eax,[ebp+36];mov cr0,eax;popfd;' in m['asm'];wp+=1
 result=dict(passed=True,profile_initializer_cases=count,concurrent_three_thread_cases=concurrency,kernel_WP_guards_checked=wp,actual_user_page_permissions=True,restore_failure_terminates_private_process=True,flags_GPR_stack_preserved=True,CPUID_higher_families_original=True,scope='Unicorn instruction execution plus modeled NT syscalls/CPU features, real emulated RX/RWX permission transitions, three interleaved initializer contexts. Kernel CR0.WP runtime preservation requires separate protected-mode/guest test, not inferred solely from emitted instructions.')
 (D/'component-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)
if __name__=='__main__':main()
