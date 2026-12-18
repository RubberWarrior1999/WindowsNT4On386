"""Independent full-state execution of synthesized LEA/MOV opcode families."""
from lea_mov_v28 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS}
def main():
 DEST.mkdir(exist_ok=True);rng=random.Random(0x28c7);pairs={}
 for mode in [16,32]:
  for dest in ORDER:
   word=WORDS[dest]
   for value in [0,1,0x8000,0xffff,0x12345678,0xffffffff]:
    for width in [16,32]:
     reg=dest if width==32 else word
     for address in [16,32]:
      # Keystone chooses the necessary address prefix from the literal
      # size only when a register is present; construct absolute manually.
      pre=(b'\x66' if width!=mode else b'')+(b'\x67' if address!=mode else b'');mr=(ORDER.index(dest)<<3)|(6 if address==16 else 5);old=pre+bytes([0x8d,mr])+(value&((1<<address)-1)).to_bytes(address//8,'little')
      for q in prove_options(old,mode):
       if q['proof']['proved']:pairs[mode,old,bytes.fromhex(q['bytes'])]=True
   for source in ['ebx','esi','edi','ebp','eax']:
    for reg in [dest,word]:
     try:old=assemble(f'lea {reg},[{source}]',mode)
     except KsError:continue
     for q in prove_options(old,mode):
      if q['proof']['proved']:pairs[mode,old,bytes.fromhex(q['bytes'])]=True
 cases=0;touches=[]
 for mode,old,new in sorted(pairs):
  u=Uc(UC_ARCH_X86,UC_MODE_32 if mode==32 else UC_MODE_16);u.mem_map(0,0x10000);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda *args:touches.append(args[2]))
  for n in range(32):
   initial={r:rng.getrandbits(32) for r in GPRS};flags=2|(rng.getrandbits(12)&0xcd5);outputs=[]
   for raw in [old,new]:
    u.mem_write(0x1000,raw+b'\x90'*16)
    # Reusing a Unicorn instance requires invalidating translated code after
    # swapping the bytes; otherwise a stale LEA could mask a MOV error.
    u.ctl_remove_cache(0x1000,0x1020)
    for r,v in initial.items():u.reg_write(REG[r],v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=1)
    outputs.append(([u.reg_read(REG[r]) for r in GPRS],u.reg_read(ux.UC_X86_REG_EFLAGS),u.reg_read(ux.UC_X86_REG_EIP)))
   assert outputs[0]==outputs[1],(mode,old.hex(),new.hex(),initial,outputs);cases+=1
 assert not touches
 (DEST/'independent-tests.json').write_text(json.dumps(dict(passed=True,engine='Unicorn 2.1.4',encoding_pairs=len(pairs),full_state_contexts=cases,modes=[16,32],translation_cache_invalidated=True,all_GPR_EFLAGS_EIP_equal=True,data_accesses=len(touches),scope='Random full32 inputs, including ESP/partial destination cases, for direct absolute/register families. Conditional contexts are separately covered by SMT and real protected-mode ROMs.'),indent=2)+'\n');print('Independent LEA/MOV pairs passed',len(pairs),cases,flush=True)
if __name__=='__main__':main()
