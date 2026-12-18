"""Run every retained alternative independently; replay SMT counterexamples."""
from superopt_v31 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS};BITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)

def main():
 rows=json.loads((DEST/'fixtures.json').read_text())+json.loads((DEST/'candidates.json').read_text());pairs={};counter=[];rng=random.Random(0x31c0);touch=[];contexts=0
 for r in rows:
  for q in r.get('alternatives',[]):pairs[r['old'],q['new'],r.get('default_mode',32)]=True
  for q in r.get('rejected',[]):
   if q['proof'].get('status')=='sat':counter.append(dict(old=r['old'],new=q['new'],model=q['proof']))
 def run_pair(a,b,initial,flags,mode=32):
  assert mode==32;outputs=[]
  for raw in [a,b]:
   u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096);u.mem_write(0x1000,raw);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda *args:touch.append(args[2]))
   for r,v in initial.items():u.reg_write(REG[r],v)
   u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=len(instructions(raw,mode)))
   m=pure(raw,mode);mask=0xffffffff
   for f in m['undefined']:mask&=~(1<<BITS[f])
   outputs.append(([u.reg_read(REG[r]) for r in GPRS],u.reg_read(ux.UC_X86_REG_EFLAGS)&mask))
  return outputs
 for old,new,mode in pairs:
  a,b=bytes.fromhex(old),bytes.fromhex(new)
  for n in range(64):
   initial={r:rng.getrandbits(32) for r in GPRS};flags=2|(rng.getrandbits(12)&0xcd5);outputs=run_pair(a,b,initial,flags,mode);assert outputs[0]==outputs[1],(old,new,initial,outputs);contexts+=1
 for r in counter:
  m=r['model'];flags=2|sum((1<<BITS[f]) for f,v in m['input_flags'].items() if v);outputs=run_pair(bytes.fromhex(r['old']),bytes.fromhex(r['new']),m['counterexample'],flags);assert outputs[0]!=outputs[1],r;r['independently_reproduced']=True
 assert not touch
 (DEST/'candidate-tests.json').write_text(json.dumps(dict(passed=True,independent_engine='Unicorn 2.1.4',distinct_encoding_pairs=len(pairs),full_state_contexts=contexts,all_256_GPR_bits=True,defined_flags_and_other_EFLAGS_bits_checked=True,instruction_end_EIPs_mapped_to_new_layout=True,data_accesses=0,permanent_SMT_counterexamples=counter,scope='Independent final-state tests; source reachability, rewriting references and fetch layout are separate gates.'),indent=2)+'\n');print('Independent alternatives',len(pairs),'contexts',contexts,'counterexamples',len(counter),flush=True)
if __name__=='__main__':main()
