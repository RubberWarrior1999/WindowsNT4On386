"""Progressive pure-register backend. v31 remains an independent reference."""
from superopt_model_v32 import *
from known_bits_v32 import known
from lea_mov_v28 import assemble,WORDS
import superopt_v31 as reference
import time
DEST=ROOT/'superopt-v32'
SUPPORTED=reference.SUPPORTED|{'adc','sbb'}
LIMITS=dict(solver_ms=400,window_seconds=6,max_queries=64,max_proposals=160,composition_rounds=2)

def pure(raw,mode=32):
 for i in instructions(raw,mode):
  if i.mnemonic not in SUPPORTED:raise ValueError('Unsupported pure opcode '+i.mnemonic)
  if any(i.reg_name(r) in ['esp','sp'] for r in i.regs_access()[1]):raise ValueError('Stack-pointer mutation')
  if i.mnemonic!='lea' and any(o.type==xc.X86_OP_MEM for o in i.operands):raise ValueError('Use independent memory/atomic backend')
  if any(p in [0xf0,0xf2,0xf3] for p in i.prefix):raise ValueError('Atomic/REP contract not pure')
 return execute(raw,mode)

@functools.lru_cache(maxsize=12000)
def proof(old,new,mode=32):
 try:a,b=pure(old,mode),pure(new,mode)
 except (ValueError,z.Z3Exception) as e:return dict(proved=False,status='unsupported',reason=str(e))
 if not a['states'] or not b['states']:return dict(proved=False,status='empty sequence not admitted')
 if a['undefined']!=b['undefined']:return dict(proved=False,status='flag-contract',old_undefined=sorted(a['undefined']),new_undefined=sorted(b['undefined']))
 s=z.Solver();s.set(timeout=LIMITS['solver_ms']);s.add(z.Or(*([a['regs'][r]!=b['regs'][r] for r in GPRS]+[a['flags'][f]!=b['flags'][f] for f in FLAGS if f not in a['undefined']])))
 result=s.check();answer=dict(proved=result==z.unsat,status=str(result),preconditions='true',preconditions_satisfiable=True,all_256_GPR_bits=True,defined_flags=sorted(set(FLAGS)-a['undefined']),undefined_flags=sorted(a['undefined']),data_accesses=0,CF_dependencies_modeled=True,Performance_final_state_contract=True)
 if result==z.sat:
  m=s.model();answer['counterexample']={r:m.eval(z.BitVec(r,32),model_completion=True).as_long() for r in GPRS};answer['input_flags']={f:z.is_true(m.eval(z.Bool(f),model_completion=True)) for f in FLAGS}
 if result==z.unknown:answer['reason']=s.reason_unknown()
 return answer

def singleton(original,index,replacement,mode):
 ins=instructions(original,mode);return b''.join(replacement if n==index else bytes(i.bytes) for n,i in enumerate(ins))

def constant_variants(i,before,mode):
 if mode!=32 or i.mnemonic!='imul' or len(i.operands)!=3 or i.operands[1].type!=X86_OP_REG or i.operands[2].type!=X86_OP_IMM:return []
 dest=i.reg_name(i.operands[0].reg);src=i.reg_name(i.operands[1].reg);width=i.operands[0].size*8
 if width not in [16,32]:return []
 value=i.operands[2].imm&((1<<width)-1);signed=value-(1<<width) if value>>(width-1) else value;k=abs(signed);out=set()
 def factors(rem,depth):
  if rem==1:return [()]
  if not depth:return []
  result=[]
  for factor in [2,3,4,5,8,9,16,32,64,128,256,512,1024,4096,65536]:
   if factor>1 and rem%factor==0:
    for tail in factors(rem//factor,depth-1):result.append((factor,)+tail)
  return result[:24]
 if k in [0,1]:out.add(assemble(f'mov {dest},{0 if k==0 else src}',mode))
 for fs in factors(k,3) if k else []:
  code=b'' if dest==src else assemble(f'mov {dest},{src}',mode)
  for factor in fs:
   if factor&(factor-1)==0:code+=assemble(f'shl {dest},{factor.bit_length()-1}',mode)
   else:
    base=FAMILIES[dest][0];code+=assemble(f'lea {dest},[{base}+{base}*{factor-1}]',mode)
  if signed<0:code+=assemble(f'neg {dest}',mode)
  if code:out.add(code)
 # Signed-digit chains use an already equivalent source register; they never
 # seize a scratch register or infer that another live register can be clobbered.
 sf=FAMILIES[src][0];source=z.Extract(width-1,0,before[sf]) if width==16 else before[sf]
 for temp in GPRS[:-1]:
  if temp==FAMILIES[dest][0]:continue
  tv=z.Extract(width-1,0,before[temp]) if width==16 else before[temp]
  if not z.eq(z.simplify(source),z.simplify(tv)):continue
  name=WORDS[temp] if width==16 else temp;digits=[];n=k
  for fs in factors(k,3) if k else []:
   if not fs or fs[0] not in [2,3,5,9]:continue
   code=assemble(f'lea {dest},[{temp}+{temp}*{fs[0]-1}]',mode)
   for factor in fs[1:]:
    if factor&(factor-1)==0:code+=assemble(f'shl {dest},{factor.bit_length()-1}',mode)
    else:
     base=FAMILIES[dest][0];code+=assemble(f'lea {dest},[{base}+{base}*{factor-1}]',mode)
   if signed<0:code+=assemble(f'neg {dest}',mode)
   out.add(code)
  while n:
   digit=2-(n%4) if n&1 else 0;digits.append(digit);n=(n-digit)//2
  if not digits:continue
  code=b'' if dest==src else assemble(f'mov {dest},{src}',mode);previous=len(digits)-1
  for bit in range(previous-1,-1,-1):
   if not digits[bit]:continue
   code+=assemble(f'shl {dest},{previous-bit};'+('add' if digits[bit]>0 else 'sub')+f' {dest},{name}',mode);previous=bit
  if previous:code+=assemble(f'shl {dest},{previous}',mode)
  if signed<0:code+=assemble(f'neg {dest}',mode)
  out.add(code)
 return sorted(out,key=lambda b:(reference.estimate(b,mode),len(b)))[:32]

def proposals(raw,mode=32):
 ins=instructions(raw,mode);model=pure(raw,mode);out={};initial={r:z.BitVec(r,32) for r in GPRS};initialflags={f:z.Bool(f) for f in FLAGS}
 def add(code,kind,evidence=None):
  if code and code!=raw and len(out)<LIMITS['max_proposals']:out.setdefault(code,dict(kind=kind,evidence=evidence))
 for n,i in enumerate(ins):
  before=model['states'][n-1][1] if n else initial;flags=model['states'][n-1][2] if n else initialflags
  for replacement in constant_variants(i,before,mode):add(singleton(raw,n,replacement,mode),'constant factor/signed-digit chain; no scratch-register assumption')
  if i.mnemonic in ['movzx','movsx']:
   name=i.reg_name(i.operands[0].reg);family,shift=FAMILIES[name];bits=known(before[family]);candidate=singleton(raw,n,b'',mode)
   # Known masks guide the search; a correlated sign extension may be removable
   # even when the masks themselves know no fixed high-bit values.
   add(candidate,'redundant '+i.mnemonic+' / known bits and sign correlation',dict(offset=i.address,destination=name,before=bits.report(),conditional_paths_assumed=False))
  if i.mnemonic=='and' and i.operands[0].type==X86_OP_REG and i.operands[1].type==X86_OP_IMM:
   family,shift=FAMILIES[i.reg_name(i.operands[0].reg)];width=i.operands[0].size*8;bits=known(before[family]);mask=i.operands[1].imm&((1<<width)-1)
   if ((bits.zero>>shift)|mask)&((1<<width)-1)==(1<<width)-1:add(singleton(raw,n,b'',mode),'known-bits redundant mask (flags still verified)',bits.report())
  if i.mnemonic in ['adc','sbb']:
   s=z.Solver();s.set(timeout=100);s.add(flags['CF'])
   if s.check()==z.unsat:add(singleton(raw,n,assemble(('add' if i.mnemonic=='adc' else 'sub')+' '+i.op_str,mode),mode),'proven zero carry/borrow',dict(offset=i.address,CF_false='UNSAT CF=true from complete prefix'))
  if n+1<len(ins):
   j=ins[n+1]
   if i.operands and j.operands and i.operands[0].type==j.operands[0].type==X86_OP_REG and i.operands[0].reg==j.operands[0].reg and len(i.operands)==len(j.operands)==2 and i.operands[1].type==j.operands[1].type==X86_OP_IMM:
    replacement=None
    if i.mnemonic==j.mnemonic and i.mnemonic in ['shl','sal','shr','sar']:
     count=(i.operands[1].imm&31)+(j.operands[1].imm&31)
     if 0<count<32:replacement=assemble(f'{i.mnemonic} {i.reg_name(i.operands[0].reg)},{count}',mode)
    if i.mnemonic==j.mnemonic and i.mnemonic in ['and','or','xor']:
     a,b=i.operands[1].imm,j.operands[1].imm;mask=a&b if i.mnemonic=='and' else a|b if i.mnemonic=='or' else a^b;width=i.operands[0].size*8;mask&=(1<<width)-1
     signed=mask-(1<<width) if mask>>(width-1) else mask;replacement=assemble(f'{i.mnemonic} {i.reg_name(i.operands[0].reg)},{signed}',mode)
    if replacement:
     add(b''.join(replacement if k==n else bytes(v.bytes) for k,v in enumerate(ins) if k!=n+1),'shift/mask chain fusion; complete flags verified')
  # Dead pure operations become removable only through the final SMT proof.
  if len(ins)>1:add(singleton(raw,n,b'',mode),'enumerative single-instruction deletion')
 return out

def synthesize(raw,mode=32,include_reference=False):
 started=time.monotonic();state=pure(raw,mode);frontier=[raw];seen={raw};accepted={};rejected=[];queries=0
 for round in range(LIMITS['composition_rounds']):
  nextfront=[]
  for parent in frontier:
   for new,meta in proposals(parent,mode).items():
    if new in seen:continue
    seen.add(new)
    if queries>=LIMITS['max_queries'] or time.monotonic()-started>LIMITS['window_seconds']:break
    p=proof(raw,new,mode);queries+=1
    row=dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in instructions(new,mode)],bytes=len(new),bytes_saved=len(raw)-len(new),proof=p,generator=meta,installed=False)
    if p['proved']:accepted[new]=row;nextfront.append(new)
    else:rejected.append(row)
   if queries>=LIMITS['max_queries'] or time.monotonic()-started>LIMITS['window_seconds']:break
  frontier=sorted(nextfront,key=lambda b:(reference.estimate(b,mode),len(b)))[:12]
  if not frontier:break
 if include_reference and not any(i.mnemonic in ['adc','sbb'] for i in instructions(raw,mode)):
  for row in reference.synthesize(raw,mode)['alternatives']:
   new=bytes.fromhex(row['new']);p=proof(raw,new,mode)
   if p['proved']:accepted.setdefault(new,dict(new=row['new'],asm=row['asm'],bytes=len(new),bytes_saved=len(raw)-len(new),proof=p,generator=dict(kind='v31 reference expression/constant chain rechecked in v32'),installed=False))
 return dict(old=raw.hex(),default_mode=mode,asm=[i.mnemonic+' '+i.op_str for i in instructions(raw,mode)],alternatives=list(accepted.values()),rejected=rejected,SMT_queries=queries,seconds=time.monotonic()-started,limits=LIMITS,
  known_bits_after=[dict(offset=i.address,registers={r:known(s[1][r]).report() for r in GPRS}) for i,s in zip(instructions(raw,mode),state['states'])],installed=False,search_complete=False)
