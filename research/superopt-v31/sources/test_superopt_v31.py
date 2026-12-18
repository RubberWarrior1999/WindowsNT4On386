"""Independent execution, including 64-bit products and partial-register state."""
from superopt_v31 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS}
FLAGBITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)

def main():
 DEST.mkdir(exist_ok=True);rng=random.Random(0x31);count=0;touch=[];families=[]
 code=[]
 for op in ['mul','imul']:
  for src in ['bl','bh','bx','ebx']:code.append(f'{op} {src}')
 for op in ['shld','shrd']:
  for dest,src,width in [('ax','bx',16),('eax','ebx',32)]:
   for k in [0,1,2,width-1,width]:code.append(f'{op} {dest},{src},{k}')
 for op in ['shl','shr','sar','rol','ror']:
  for dest,width in [('al',8),('ax',16),('eax',32)]:
   for k in [0,1,2,width-1]:code.append(f'{op} {dest},{k}')
 code+=['movzx eax,bh','movsx eax,bh','movzx eax,bx','movsx eax,bx','and ah,0x7f','xor ax,0x1234','lea ax,[ebx+esi-32768]']
 for asm in code:
  raw=assemble(asm,32);m=pure(raw);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096);u.mem_write(0x1000,raw)
  u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda *args:touch.append(args[2]))
  for n in range(40):
   edge=[0,1,0xffffffff,0x80000000,0x7fffffff,0x8000,0xffff,0x80,0xff]
   initial={r:edge[(n+j)%len(edge)] if n<len(edge) else rng.getrandbits(32) for j,r in enumerate(GPRS)};flags=2|(rng.getrandbits(12)&0xcd5)
   for r,v in initial.items():u.reg_write(REG[r],v)
   u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=1)
   bindings=[(z.BitVec(r,32),BV(v,32)) for r,v in initial.items()]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in FLAGBITS.items()]
   for r in GPRS:assert u.reg_read(REG[r])==z.simplify(z.substitute(m['regs'][r],*bindings)).as_long(),(asm,r,initial)
   for f,bit in FLAGBITS.items():
    if f not in m['undefined']:assert bool(u.reg_read(ux.UC_X86_REG_EFLAGS)&(1<<bit))==z.is_true(z.simplify(z.substitute(m['flags'][f],*bindings))),(asm,f,initial)
   count+=1
  families.append(asm)
 cases=[('full 64-bit MUL cannot become low-half SHL','mul ebx','shl eax,1',False),
  ('CF/OF multiplication overflow retained','imul eax,eax,3','lea eax,[eax+eax*2]',False),
  ('overwrite flags permits product fusion','imul eax,eax,3;lea eax,[eax+7];test eax,eax','lea eax,[eax+eax*2+7];test eax,eax',True),
  ('SHLD bits from second source cannot vanish','shld eax,ebx,1','shl eax,1',False),
  ('partial writes preserve high half','mov ax,bx','mov eax,ebx',False),
  ('stack mutation excluded','mov esp,eax;mov esp,ebx','mov esp,ebx',False),
  ('memory is not a pure value','mov eax,[ebx];and eax,0','xor eax,eax',False),
  ('correlations give constant','mov eax,ebx;sub eax,ebx;test eax,eax','xor eax,eax;test eax,eax',True)]
 regress=[]
 for name,a,b,expected in cases:
  p=proof(assemble(a,32),assemble(b,32));assert p['proved']==expected,(name,p);regress.append(dict(name=name,old=a,new=b,result=p))
 assert not touch
 (DEST/'model-tests.json').write_text(json.dumps(dict(passed=True,independent_engine='Unicorn 2.1.4',instruction_families=families,contexts=count,all_256_GPR_bits=True,defined_flags_checked=True,data_accesses=0,regressions=regress,double_width_results_tested=True),indent=2)+'\n')
 print('Superoptimizer model independently checked',count,'contexts',flush=True)
if __name__=='__main__':main()
