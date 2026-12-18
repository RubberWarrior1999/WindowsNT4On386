"""Independent ADC/SBB/extension semantics and known-bits soundness."""
from superopt_v32 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as ux
import random,hashlib
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS};FB=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)
def main():
 DEST.mkdir(exist_ok=True);rng=random.Random(0x32adc);cases=0;touch=[];families=[]
 for op in ['adc','sbb']:
  for dest,src in [('al','bl'),('ah','bh'),('ax','bx'),('eax','ebx')]:
   for rhs in [src,'0','1','-1','127','-128']:
    asm=f'{op} {dest},{rhs}';raw=assemble(asm,32);m=pure(raw);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096);u.mem_write(0x1000,raw);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda *args:touch.append(args[2]))
    for carry in [0,1]:
     for n in range(40):
      edges=[0,1,0xffffffff,0x7fffffff,0x80000000,0x7fff,0x8000,0xffff,0x7f,0x80,0xff,0xf]
      initial={r:edges[(n+j)%len(edges)] if n<len(edges) else rng.getrandbits(32) for j,r in enumerate(GPRS)};flags=2|(rng.getrandbits(12)&0xcd4)|carry
      for r,v in initial.items():u.reg_write(REG[r],v)
      u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=1)
      bindings=[(z.BitVec(r,32),BV(v,32)) for r,v in initial.items()]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in FB.items()]
      for r in GPRS:assert u.reg_read(REG[r])==z.simplify(z.substitute(m['regs'][r],*bindings)).as_long(),(asm,r,initial,carry)
      for f,bit in FB.items():assert bool(u.reg_read(ux.UC_X86_REG_EFLAGS)&(1<<bit))==z.is_true(z.simplify(z.substitute(m['flags'][f],*bindings))),(asm,f,initial,carry)
      cases+=1
    families.append(asm)
 multi=[]
 for op,high in [('add','adc'),('sub','sbb')]:
  for lo,hi,src,src_hi,width in [('al','ah','bl','bh',8),('ax','dx','bx','cx',16),('eax','edx','ebx','ecx',32)]:
   raw=assemble(f'{op} {lo},{src};{high} {hi},{src_hi}',32);m=pure(raw);lowmask=(1<<width)-1
   if width==8:a=z.Extract(15,0,z.BitVec('eax',32));b=z.Extract(15,0,z.BitVec('ebx',32));actual=z.Extract(15,0,m['regs']['eax'])
   else:a=z.Concat(z.Extract(width-1,0,z.BitVec('edx',32)),z.Extract(width-1,0,z.BitVec('eax',32)));b=z.Concat(z.Extract(width-1,0,z.BitVec('ecx',32)),z.Extract(width-1,0,z.BitVec('ebx',32)));actual=z.Concat(z.Extract(width-1,0,m['regs']['edx']),z.Extract(width-1,0,m['regs']['eax']))
   expected=a+b if op=='add' else a-b;s=z.Solver();s.set(timeout=1500);s.add(actual!=expected);assert s.check()==z.unsat
   cf=z.ULT(expected,a) if op=='add' else z.ULT(a,b);s=z.Solver();s.add(m['flags']['CF']!=cf);assert s.check()==z.unsat
   multi.append(dict(sequence=raw.hex(),width=width*2,result_and_final_carry_UNSAT=True))
 fixtures=[
  ('movzx-known-shr','shr eax,16;movzx eax,ax','shr eax,16',True),
  ('movsx-sign-correlation','sar eax,16;movsx eax,ax','sar eax,16',True),
  ('movsx-positive-mask','and eax,127;movsx eax,al','and eax,127',True),
  ('movsx-negative-high-half','movsx eax,ax;movsx eax,ax','movsx eax,ax',True),
  ('partial-byte-not-zeroed','mov al,bl;movzx eax,al','mov al,bl',False),
  ('signed-not-unsigned','and eax,255;movsx eax,al','and eax,255',False),
  ('carry-chain-live','add eax,ebx;adc edx,ecx','add eax,ebx;add edx,ecx',False),
  ('borrow-chain-live','sub eax,ebx;sbb edx,ecx','sub eax,ebx;sub edx,ecx',False),
  ('dead-low-zero-add','add eax,0;adc edx,0','add edx,0',True),
  ('dead-low-zero-sub','sub eax,0;sbb edx,0','sub edx,0',True),
  ('shifts-flags-killed','shr eax,8;shr eax,8;and eax,65535;test eax,eax','shr eax,16;test eax,eax',True),
  ('OF-not-killed','shl eax,1;shl eax,1','shl eax,2',False),
 ]
 regress=[];bitproofs=0
 for name,a,b,expected in fixtures:
  old,new=assemble(a,32),assemble(b,32);p=proof(old,new);assert p['proved']==expected,(name,p);regress.append(dict(name=name,old=old.hex(),new=new.hex(),proof=p))
  for _,regs,_,_ in pure(old)['states']:
   for reg,expr in regs.items():
    k=known(expr);assert not k.zero&k.one;s=z.Solver();s.set(timeout=400);s.add(z.Or((expr&BV(k.zero,32))!=0,(expr&BV(k.one,32))!=BV(k.one,32)));assert s.check()==z.unsat,(name,reg,k);bitproofs+=1
 assert proof(assemble('shl al,8;adc eax,0',32),assemble('adc eax,0',32))['status']=='unsupported'
 assert not touch
 for r in json.loads((DEST/'v31-reference-hashes.json').read_text()):assert hashlib.sha256((ROOT/r['file']).read_bytes()).hexdigest()==r['sha256']
 (DEST/'model-tests.json').write_text(json.dumps(dict(passed=True,independent_engine='Unicorn 2.1.4',ADC_SBB_full_state_contexts=cases,register_and_immediate_families=families,all_six_arithmetic_flags_checked=True,multiprecision_proofs=multi,known_bit_invariants_UNSAT=bitproofs,regressions=regress,data_accesses=len(touch),undefined_CF_consumption_rejected=True,v31_unchanged=True),indent=2)+'\n');print('ADC/SBB independent states',cases,'multiprecision',len(multi),'known-bit proofs',bitproofs,flush=True)
if __name__=='__main__':main()
