"""Permanent distinctions: values, final flags, memory faults, and TF boundaries."""
from lea_sequences_v29 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS}
def main():
 DEST.mkdir(exist_ok=True);tests=[]
 pairs=[('LEA-LEA','lea eax,[eax+1];lea eax,[eax+2]','lea eax,[eax+3]',True,False),('SHL flags matter','shl eax,1;lea eax,[eax+4]','lea eax,[eax+eax+4]',False,False),('SHL flags overwritten','shl eax,1;lea eax,[eax+4];test eax,eax','lea eax,[eax+eax+4];test eax,eax',True,False),('IMUL flags overwritten','imul eax,eax,3;lea eax,[eax+10];test eax,eax','lea eax,[eax+eax*2+10];test eax,eax',True,False),('dead intermediate still visible','lea eax,[ebx+7];mov eax,edx','mov eax,edx',True,False),('strict exact SIB','.byte 141,67,0;lea eax,[eax+2];test eax,eax','.byte 141,4,35;lea eax,[eax+2];test eax,eax',True,True),('no removed memory read','mov eax,[ebx];lea eax,[eax+2]','lea eax,[ebx+2]',False,False)]
 for name,old,new,final,strict in pairs:
  a,b=assemble(old,32),assemble(new,32);p,q=proof(a,b),proof(a,b,strict=True);assert p['proved']==final and q['proved']==strict,(name,p,q);tests.append(dict(name=name,old=a.hex(),new=b.hex(),final=p,strict=q))
 # Independently validate all defined IMUL flags and result bits, including
 # signed overflow. Undefined SF/ZF/AF/PF are not promoted to fixed values.
 rng=random.Random(0x29);count=0
 for width in [16,32]:
  for k in [0,1,-1,2,3,5,9,127,128,0x10000]:
   if width==16 and not -32768<=k<=32767:continue
   reg='ax' if width==16 else 'eax';raw=assemble(f'imul {reg},{reg},{k}',32);m=execute(raw);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096);u.mem_write(0x1000,raw)
   for _ in range(32):
    initial={r:rng.getrandbits(32) for r in GPRS};flags=2|(rng.getrandbits(12)&0xcd5)
    for r,v in initial.items():u.reg_write(REG[r],v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=1);bindings=[(z.BitVec(r,32),BV(v,32)) for r,v in initial.items()]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in [('CF',0),('PF',2),('AF',4),('ZF',6),('SF',7),('OF',11)]]
    for r in GPRS:assert u.reg_read(REG[r])==z.simplify(z.substitute(m['regs'][r],*bindings)).as_long()
    for f,bit in [('CF',0),('OF',11)]:assert bool(u.reg_read(ux.UC_X86_REG_EFLAGS)&(1<<bit))==z.is_true(z.simplify(z.substitute(m['flags'][f],*bindings)))
    count+=1
 (DEST/'regressions.json').write_text(json.dumps(dict(passed=True,cases=tests,independent_IMUL_contexts=count,independent_engine='Unicorn 2.1.4',double_width_MUL_IMUL_not_replaced=True,scope='Final GPR/defined flags and strict boundaries are separate gates. Undefined flag contracts remain explicit; memory operations are never removed by this pure synthesis.'),indent=2)+'\n');print('Sequence regression and independent IMUL checks passed',count,flush=True)
if __name__=='__main__':main()
