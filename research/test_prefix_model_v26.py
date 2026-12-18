"""Independent Unicorn-vs-SMT validation at every instruction boundary."""
from prefix_alternatives_v26 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_MODE_16
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS}
FLAG={'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11}
DEST=ROOT/'prefix-v26'

def concrete(expr,bindings):
 v=z.simplify(z.substitute(expr,*bindings))
 if z.is_true(v):return True
 if z.is_false(v):return False
 assert z.is_bv_value(v),v
 return v.as_long()

def main():
 rng=random.Random(0x3862603);corpus=set()
 base=['mov ax,bx','mov al,bh','mov ah,cl','movzx eax,bx','movsx eax,bx','movzx ax,bl','movsx ax,bh','and ax,0xff','or ah,0x80','xor al,cl','test ax,bx','cmp ax,0x8000','add ax,bx','sub ax,1','inc ax','dec ax','neg ax','not ax','xchg ax,bx','shl ax,1','shl ax,7','shr ax,1','sar ax,3','rol ax,1','ror ax,3','lea eax,[ebx+esi*2-7]','lea ax,[bx+si+3]','mov ax,word ptr [esi]','movzx eax,word ptr [esi]','mov word ptr [esi],ax','inc byte ptr [esi]','xchg word ptr [esi],ax','mov eax,dword ptr [bx+si]','lea eax,[bx+si]']
 for mode in [16,32]:
  for asm in base:
   try:raw=assemble(asm,mode);execute(raw,mode);corpus.add((mode,raw))
   except (ValueError,KsError):pass
 for path in (DEST/'priority').glob('*.json'):
  r=json.loads(path.read_text())
  rows=r.get('candidates',[])
  rows=[x for x in rows if x['status']=='proved_every_boundary'][:40]+[x for x in rows if x['status']!='proved_every_boundary'][:40]
  for row in rows:
   for suffix in ['original','replacement']:
    raw=bytes.fromhex(row['context']+row[suffix])
    if not execute(raw)['events']:corpus.add((32,raw))
 modular=DEST/'lea-modular/synthetic.json'
 if modular.exists():
  for row in json.loads(modular.read_text())['alternatives']:
   corpus.add((32,bytes.fromhex(row['old'])));corpus.add((32,bytes.fromhex(row['new'])))
 count=0;boundaries=0;memchecks=0
 for mode,raw in sorted(corpus):
  model=execute(raw,mode);ins=instructions(raw,mode)
  for sample in range(16):
   u=Uc(UC_ARCH_X86,UC_MODE_32 if mode==32 else UC_MODE_16);u.mem_map(0,0x400000);start=0x1000;u.mem_write(start,raw)
   initial={r:rng.getrandbits(32) for r in GPRS};initial.update(esp=0x200000,esi=0x30000,ebx=0x2100,ebp=0x2300,edi=0x31000)
   for r,v in initial.items():u.reg_write(REG[r],v)
   flags=2|(rng.getrandbits(12)&0xcd5);u.reg_write(ux.UC_X86_REG_EFLAGS,flags)
   bindings=[(z.BitVec(r,32),BV(v,32)) for r,v in initial.items()]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in FLAG.items()]
   for j,i in enumerate(ins):
    events=[e for e in model['events'] if e['instruction']==j]
    # All modeled test addresses use flat, default segments. Distinct segment
    # bases and real fault/retry are tested separately in the private ROM.
    for e in events:
     if e['kind']!='read':continue
     at=concrete(e['address'],bindings);assert 0<=at<0x3ffffc,(mode,raw.hex(),at)
     # Do not inject a new value between paired read/write events.
     if not any(p['kind']=='write' and concrete(p['address'],bindings)==at for p in model['events'] if p['instruction']<j):u.mem_write(at,rng.randbytes(e['width']))
     value=int.from_bytes(u.mem_read(at,e['width']),'little');bindings.append((e['value'],BV(value,e['width']*8)))
    u.emu_start(start+i.address,start+i.address+i.size,count=1)
    state=model['states'][j]
    for r in GPRS:assert u.reg_read(REG[r])==concrete(state[1][r],bindings),(mode,raw.hex(),j,r,hex(u.reg_read(REG[r])),concrete(state[1][r],bindings))
    actual=u.reg_read(ux.UC_X86_REG_EFLAGS)
    for f,bit in FLAG.items():
     if f not in state[3]:assert bool(actual&(1<<bit))==concrete(state[2][f],bindings),(mode,raw.hex(),j,f)
    for e in events:
     if e['kind']=='write':
      at=concrete(e['address'],bindings);assert int.from_bytes(u.mem_read(at,e['width']),'little')==concrete(e['value'],bindings);memchecks+=1
    boundaries+=1
   count+=1
 result=dict(passed=True,independent_engine='Unicorn 2.1.4',model_solver=z.get_version_string(),encodings=len(corpus),initial_contexts=count,instruction_boundaries=boundaries,memory_write_checks=memchecks,default_modes=[16,32],all_GPR_bits=True,all_defined_arithmetic_flags=True,limits='Flat segments, supported opcodes only. Undefined flags are not compared. Real segmentation, CPL3, COW and page failures are separate 86Box ROM tests; this is model validation, not release approval.')
 (DEST/'model-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
