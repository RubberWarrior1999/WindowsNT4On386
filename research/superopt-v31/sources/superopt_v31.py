"""Bounded SSA superoptimization. Pure windows only; no implicit liveness guesses.

Search is incomplete by design. A budget stop, UNKNOWN or sampling match never
constitutes approval. All retained alternatives require a full final-state SMT
proof. Memory, stack mutations and unproved code identity remain separate gates.
"""
from superopt_model_v31 import *
from lea_mov_v28 import assemble,WORDS
from lea_sequences_v29 import affine,one_instruction
import time,hashlib
DEST=ROOT/'superopt-v31'
BUDGET=dict(window_seconds=6.0,generation_seconds=2.0,solver_ms=180,beam_width=24,chain_depth=4,
            generated_states=1000,SMT_queries=40,module_windows=80,
            family_windows=3,queue_windows=240,normalization_cache=8192)
SUPPORTED={'lea','mov','movzx','movsx','add','sub','inc','dec','neg','imul','mul',
           'shl','sal','shr','sar','shld','shrd','rol','ror','and','or','xor','not','test','cmp'}
PROOF_CACHE={}

def pure(raw,mode=32):
 ins=instructions(raw,mode)
 for i in ins:
  if i.mnemonic not in SUPPORTED:raise ValueError('unsupported '+i.mnemonic)
  _,writes=i.regs_access()
  if any(i.reg_name(r) in ['esp','sp'] for r in writes):raise ValueError('stack pointer mutation')
  if i.mnemonic!='lea' and any(o.type==xc.X86_OP_MEM for o in i.operands):raise ValueError('memory/fault/atomic proof required')
  if any(p in [0xf0,0xf2,0xf3] for p in i.prefix):raise ValueError('atomic/REP window')
 return execute(raw,mode)

def normal(state):
 return tuple(z.simplify(state['regs'][r]).sexpr() for r in GPRS)+tuple(
  f+('=UNDEFINED' if f in state['undefined'] else '='+z.simplify(state['flags'][f]).sexpr()) for f in FLAGS)

@functools.lru_cache(maxsize=8192)
def witnesses(raw,mode=32):
 m=pure(raw,mode);rows=[]
 for seed in [0,1,0x8765abcd]:
  initial={r:(seed*(j+1)+j*0x1234567)&0xffffffff for j,r in enumerate(GPRS)}
  bindings=[(z.BitVec(r,32),BV(v,32)) for r,v in initial.items()]+[(z.Bool(f),z.BoolVal(bool((seed>>j)&1))) for j,f in enumerate(FLAGS)]
  values=tuple(z.simplify(z.substitute(m['regs'][r],*bindings)).as_long() for r in GPRS)
  flagvalues=tuple((f,z.is_true(z.simplify(z.substitute(m['flags'][f],*bindings)))) for f in FLAGS if f not in m['undefined'])
  rows.append((values,flagvalues))
 return tuple(rows)

@functools.lru_cache(maxsize=8192)
def proof(old,new,mode=32):
 try:a,b=pure(old,mode),pure(new,mode)
 except (ValueError,z.Z3Exception) as e:return dict(proved=False,status='unsupported',reason=str(e))
 if a['undefined']!=b['undefined']:return dict(proved=False,status='flag-contract',reason='defined/undefined contracts differ')
 signature=(normal(a),normal(b),'true')
 if signature in PROOF_CACHE:return dict(PROOF_CACHE[signature],normalized_proof_reused=True)
 # No preconditions are invented. The transparent input domain is satisfiable.
 s=z.Solver();s.set(timeout=BUDGET['solver_ms'])
 s.add(z.Or(*([a['regs'][r]!=b['regs'][r] for r in GPRS]+[
  a['flags'][f]!=b['flags'][f] for f in FLAGS if f not in a['undefined']])))
 result=s.check();answer=dict(proved=result==z.unsat,status=str(result),
  all_256_GPR_bits=True,defined_flags=sorted(set(FLAGS)-a['undefined']),
  undefined_flags=sorted(a['undefined']),preconditions='true',preconditions_satisfiable=True,
  memory_events=0,stack_pointer_unchanged=True,solver=z.get_version_string(),
  observation='Final state only; internal TF events intentionally differ. Fetch layout and new-code debugging require separate validation.')
 if result==z.sat:
  m=s.model();answer['counterexample']={r:m.eval(z.BitVec(r,32),model_completion=True).as_long() for r in GPRS}
  answer['input_flags']={f:z.is_true(m.eval(z.Bool(f),model_completion=True)) for f in FLAGS}
 if result==z.unknown:answer['reason']=s.reason_unknown()
 if len(PROOF_CACHE)<BUDGET['normalization_cache']:PROOF_CACHE[signature]=answer
 return answer

def ssa(raw,mode=32):
 m=pure(raw,mode);rows=[];versions={r:0 for r in GPRS};previous={r:z.BitVec(r,32) for r in GPRS}
 for i,(_,regs,flags,uf) in zip(instructions(raw,mode),m['states']):
  assignments={}
  for r in GPRS:
   if not z.eq(z.simplify(regs[r]),z.simplify(previous[r])):
    versions[r]+=1;assignments[f'{r}_{versions[r]}']=z.simplify(regs[r]).sexpr()
  rows.append(dict(offset=i.address,bytes=bytes(i.bytes).hex(),instruction=i.mnemonic+' '+i.op_str,
                   assignments=assignments,flags={f:'undefined' if f in uf else z.simplify(flags[f]).sexpr() for f in FLAGS}))
  previous=regs
 return rows

def estimate(raw,mode=32):
 """Only a search heuristic, never reported as measured CPU cycles."""
 cost=0
 for i in instructions(raw,mode):
  cost+=12 if i.mnemonic in ['imul','mul'] else 3 if i.mnemonic in ['shl','shr','sar','shld','shrd','rol','ror'] else 2
 return cost

def boolean_forms(dest,expr,mode):
 """Infer masks from endpoints; endpoint agreement is not a proof."""
 if mode!=32:return []
 variables=[z.BitVec(r,32) for r in GPRS];out=[]
 def value(bindings):
  v=z.simplify(z.substitute(expr,*bindings));return v.as_long() if z.is_bv_value(v) else None
 zero=value([(v,BV(0,32)) for v in variables])
 if zero is None:return []
 for src in GPRS[:-1]:
  high=value([(v,BV(0xffffffff if str(v)==src else 0,32)) for v in variables])
  if high is None:continue
  prefix=b'' if src==dest else assemble(f'mov {dest},{src}',32)
  for op,k in [('and',high),('or',zero),('xor',zero)]:
   if op=='and' and zero!=0 or op=='or' and high!=0xffffffff or op=='xor' and high!=(zero^0xffffffff):continue
   signed=k-(1<<32) if k>=1<<31 else k
   out.append(prefix+assemble(f'{op} {dest},{signed}',32))
 return out

@functools.lru_cache(maxsize=1024)
def chains(src,dest,k):
 """Beam search over modular coefficient states, not a table of constants."""
 if src=='esp' or dest=='esp':return ()
 mask=0xffffffff;target=k&mask;zero=b'' if src==dest else assemble(f'mov {dest},{src}',32)
 beam=[(1,zero)];best={1:(estimate(zero) if zero else 0,len(zero))};found=[];generated=0
 for depth in range(BUDGET['chain_depth']):
  proposals={}
  for coeff,raw in beam:
   opts=[(coeff*factor,f'lea {dest},[{dest}+{dest}*{factor-1}]') for factor in [2,3,5,9]]
   opts += [(coeff<<n,f'shl {dest},{n}') for n in range(1,9)]
   opts += [(-coeff,f'neg {dest}')]
   if src!=dest:
    opts += [(coeff+1,f'add {dest},{src}'),(coeff-1,f'sub {dest},{src}')]
    for scale in [1,2,4,8]:
     opts += [(coeff+scale,f'lea {dest},[{dest}+{src}*{scale}]'),(1+coeff*scale,f'lea {dest},[{src}+{dest}*{scale}]')]
   for value,asm in opts:
    value&=mask;generated+=1
    if generated>BUDGET['generated_states']:break
    try:code=raw+assemble(asm,32)
    except Exception:continue
    score=(estimate(code),len(code))
    if value==target:found.append(code)
    if value in best and best[value]<=score:continue
    best[value]=score
    if value not in proposals or (estimate(proposals[value]),len(proposals[value]))>score:proposals[value]=code
   if generated>BUDGET['generated_states']:break
  # Hamming distance is guidance only. SMT independently checks every solution.
  ordered=sorted(proposals.items(),key=lambda p:((p[0]^target).bit_count()*2+estimate(p[1]),len(p[1])))
  beam=ordered[:BUDGET['beam_width']]
  if not beam or generated>BUDGET['generated_states']:break
 return tuple(sorted(set(found),key=lambda x:(estimate(x),len(x)))[:8])

def synthesize(old,mode=32):
 started=time.monotonic();ins=instructions(old,mode);state=pure(old,mode);proposals={};queries=0;rejected=[]
 def add(new,kind):
  if new and new!=old and len(new)<=len(old)+12:proposals.setdefault(new,kind)
 # Enumerate deletions of arbitrary contiguous subsequences. Full-state proof
 # prevents treating an externally visible intermediate result as dead.
 for width in range(len(ins)-1,0,-1):
  for at in range(len(ins)-width+1):
   add(b''.join(bytes(i.bytes) for j,i in enumerate(ins) if not at<=j<at+width),'enumerative subsequence deletion')
 # Retain prefixes/suffixes: correlations and killed flags are proved in situ.
 for prefixn in range(min(3,len(ins)-1)):
  prefix=b''.join(bytes(i.bytes) for i in ins[:prefixn])
  for tailn in range(min(4,len(ins)-prefixn-1)):
   tail=b''.join(bytes(i.bytes) for i in ins[-tailn:]) if tailn else b''
   body=ins[prefixn:len(ins)-tailn if tailn else len(ins)]
   if not body:continue
   end=pure(prefix+b''.join(bytes(i.bytes) for i in body),mode)
   for dest in GPRS[:-1]:
    if z.eq(z.simplify(end['regs'][dest]),z.BitVec(dest,32)):continue
    for new in boolean_forms(dest,end['regs'][dest],mode):
     add(new+tail,'enumerated Boolean mask endpoints + SMT')
     if prefix:add(prefix+new+tail,'Boolean mask + retained prefix/suffix')
    for bits in [32,16]:
     expr=end['regs'][dest] if bits==32 else z.Extract(15,0,end['regs'][dest]);aff=affine(expr,bits)
     if not aff:continue
     coeff,constant=aff
     for new in one_instruction(dest,bits,mode,coeff,constant):
      add(new+tail,'inferred affine expression + retained suffix')
      if prefix:add(prefix+new+tail,'inferred expression + retained prefix/suffix')
     if bits==32 and mode==32 and len(coeff)==1 and len(body)>=2:
      src,k=next(iter(coeff.items()))
      for new in chains(src,dest,k):
       if constant:
        new+=assemble(f'lea {dest},[{dest}{constant-(1<<32) if constant>=1<<31 else constant:+d}]',32)
       add(new+tail,'modular coefficient beam + retained suffix')
   if time.monotonic()-started>BUDGET['generation_seconds']:break
  if time.monotonic()-started>BUDGET['generation_seconds']:break
 # Also retain the prefix for algebraic substitutions in the remaining body.
 # Erasure handles constants made dead by earlier MOV/MOVZX independently.
 ranked=sorted(proposals,key=lambda raw:(estimate(raw,mode),len(raw)))
 approved=[];seen=set()
 for new in ranked:
  if queries>=BUDGET['SMT_queries'] or time.monotonic()-started>BUDGET['window_seconds']:break
  try:
   if witnesses(old,mode)!=witnesses(new,mode):
    rejected.append(dict(new=new.hex(),proof=dict(proved=False,status='concrete-disproof',reason='Permanent deterministic full-state regression witnesses differ')));continue
   key=normal(pure(new,mode))
  except (ValueError,z.Z3Exception):continue
  if key in seen:continue
  seen.add(key);queries+=1;p=proof(old,new,mode)
  if p['proved']:approved.append(dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in instructions(new,mode)],
    proof=p,generator=proposals[new],bytes=len(new),bytes_saved=len(old)-len(new),
    instructions=len(instructions(new,mode)),search_heuristic=estimate(new,mode),
    measured_cycles={},installed=False))
  else:rejected.append(dict(new=new.hex(),proof=p))
 return dict(alternatives=approved,rejected=rejected,SSA=ssa(old,mode),
             original_bytes=len(old),original_instructions=len(ins),generated=len(proposals),SMT_queries=queries,
             seconds=time.monotonic()-started,budget=BUDGET,
             search_complete=False,budget_exhausted=queries>=BUDGET['SMT_queries'] or time.monotonic()-started>BUDGET['window_seconds'],
             installed=False,release_gate='Code/ref/relocation and exception/layout proof + whole-sequence positive per-CPU timing + stability required')
