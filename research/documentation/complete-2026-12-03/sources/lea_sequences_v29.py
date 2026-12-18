"""Symbolic sequence synthesis: final-state and per-boundary results kept apart."""
from sequence_model_v29 import *
from lea_mov_v28 import mov_register,mov_immediate,ORDER,WORDS,assemble
from equivalent_encoding_v23 import alu_variants,ea_variants
DEST=ROOT/'lea-sequence-v29'

def proof(old,new,mode=32,strict=False):
 try:a,b=execute(old,mode),execute(new,mode)
 except (ValueError,z.Z3Exception) as e:return dict(proved=False,reason='unsupported',detail=str(e))
 if a['events'] or b['events']:return dict(proved=False,reason='memory/atomic/stack events require a separate fault-context proof; not fused')
 if strict and [q[0] for q in a['states']]!=[q[0] for q in b['states']]:return dict(proved=False,reason='TF/#DB instruction boundaries differ')
 pairs=list(zip(a['states'],b['states'])) if strict else [(a['states'][-1],b['states'][-1])]
 diffs=[]
 for x,y in pairs:
  if x[3]!=y[3]:return dict(proved=False,reason='defined/undefined flag contracts differ',old_undefined=sorted(x[3]),new_undefined=sorted(y[3]))
  diffs.extend(x[1][r]!=y[1][r] for r in GPRS);diffs.extend(x[2][f]!=y[2][f] for f in FLAGS if f not in x[3])
 s=z.Solver();s.set(timeout=500);s.add(z.Or(*diffs));r=s.check()
 return dict(proved=r==z.unsat,reason='UNSAT full GPR/defined-flag difference' if r==z.unsat else 'counterexample' if r==z.sat else 'solver limit',counterexample={str(d):str(s.model()[d]) for d in s.model().decls()} if r==z.sat else None,boundaries_compared=strict,undefined_contracts_equal=True,scope='Transparent initial state; final-state proof alone does not preserve EIP/debug points')

def affine(expr,width):
 variables=[z.BitVec(r,32) for r in GPRS];zeros=[(v,BV(0,32)) for v in variables]
 def val(bindings):
  q=z.simplify(z.substitute(expr,*bindings));return q.as_long() if z.is_bv_value(q) else None
 constant=val(zeros)
 if constant is None:return None
 coeff={}
 for n,r in enumerate(GPRS):
  bindings=[(v,BV(int(j==n),32)) for j,v in enumerate(variables)];v=val(bindings)
  if v is None:return None
  c=(v-constant)&((1<<width)-1)
  if c:coeff[r]=c
 candidate=BV(constant,width)
 for r,c in coeff.items():candidate+=((z.BitVec(r,32) if width==32 else z.Extract(width-1,0,z.BitVec(r,32)))*c)
 s=z.Solver();s.set(timeout=250);s.add(expr!=candidate)
 return (coeff,constant) if s.check()==z.unsat else None

def one_instruction(dest,width,mode,coeff,constant):
 out=set();reg=dest if width==32 else WORDS[dest]
 if not coeff:out.update(mov_immediate(dest,constant,width,mode))
 if len(coeff)==1 and list(coeff.values())==[1] and constant==0:out.update(mov_register(dest,next(iter(coeff)),width,mode))
 sources=list(coeff)
 for base in [None]+sources:
  for index in [None]+sources:
   if index=='esp':continue
   for scale in [1,2,4,8]:
    actual=collections.Counter()
    if base:actual[base]+=1
    if index:actual[index]+=scale
    if dict(actual)!=coeff:continue
    if not actual:continue
    textparts=([base] if base else [])+([index+(f'*{scale}' if scale!=1 else '')] if index else []);expr='+'.join(textparts);disp=constant-(1<<width) if constant>>(width-1) else constant;expr+=f'{disp:+d}' if disp else ''
    if mode==16:expr=expr.replace('eax','ax').replace('ebx','bx').replace('ecx','cx').replace('edx','dx').replace('esi','si').replace('edi','di').replace('ebp','bp').replace('esp','sp')
    try:out.add(assemble(f'lea {reg},[{expr}]',mode))
    except Exception:pass
 return out

def synthesize(old,mode=32):
 ins=instructions(old,mode);out={}
 for tailn in range(min(3,len(ins))):
  body=ins[:-tailn] if tailn else ins;tail=b''.join(bytes(i.bytes) for i in ins[-tailn:]) if tailn else b''
  if len(body)<2:continue
  raw=b''.join(bytes(i.bytes) for i in body)
  try:state=execute(raw,mode)
  except (ValueError,z.Z3Exception):continue
  if state['events']:continue
  changed=[r for r in GPRS if not z.eq(z.simplify(state['regs'][r]),z.BitVec(r,32))]
  if len(changed)!=1:continue
  dest=changed[0]
  for width in [32,16]:
   expr=state['regs'][dest] if width==32 else z.Extract(15,0,state['regs'][dest]);aff=affine(expr,width)
   if not aff:continue
   coeff,constant=aff;candidates=one_instruction(dest,width,mode,coeff,constant)
   # Automatically derive two-LEA chains from the coefficient actually found.
   if len(coeff)==1 and width==32 and mode==32:
    src,k=next(iter(coeff.items()))
    for a in [2,3,4,5,8,9]:
     for b in [2,3,4,5,8,9]:
      if a*b!=k:continue
      for first in one_instruction(dest,32,32,{src:a},0):
       for second in one_instruction(dest,32,32,{dest:b},constant):candidates.add(first+second)
   for candidate in candidates:
    new=candidate+tail
    if new==old:continue
    final=proof(old,new,mode);strict=proof(old,new,mode,True)
    if final['proved']:out[new]=dict(new=new.hex(),asm=[text(i) for i in instructions(new,mode)],final_proof=final,strict_proof=strict,potential_bytes_saved=len(old)-len(new),old_instruction_count=len(ins),new_instruction_count=len(instructions(new,mode)),kind='expression-derived fusion',installed=False)
 # Independent exact-size encoding alternatives preserve every boundary.
 for n,i in enumerate(ins):
  if i.mnemonic!='lea' or mode!=32:continue
  variants=alu_variants(bytes(i.bytes));raw=bytes(i.bytes)
  if i.modrm_offset and i.modrm>>6!=3:
   off=i.modrm_offset;mr=i.modrm;has_sib=i.addr_size==4 and mr&7==4;sb=raw[off+1] if has_sib else None;disp=raw[i.disp_offset:i.disp_offset+i.disp_size] if i.disp_size else b'';tail=raw[off+1+int(has_sib)+i.disp_size:]
   for mm,ss,dd in ea_variants(mr,sb,disp,i.addr_size):
    code=raw[:off]+bytes([mm])+(bytes([ss]) if ss is not None else b'')+dd+tail;variants.append(dict(bytes=code.hex(),added_redundant_segment_prefix=False))
  for q in variants:
   code=bytes.fromhex(q['bytes'])
   if len(code)!=i.size or code==bytes(i.bytes) or q['added_redundant_segment_prefix']:continue
   new=b''.join(code if j==n else bytes(k.bytes) for j,k in enumerate(ins));strict=proof(old,new,mode,True)
   if strict['proved']:out[new]=dict(new=new.hex(),asm=[text(k) for k in instructions(new,mode)],final_proof=proof(old,new,mode),strict_proof=strict,potential_bytes_saved=0,kind='same-boundary ModR/M/SIB encoding',installed=False)
 return list(out.values())

def fixtures():
 DEST.mkdir(exist_ok=True);rows=[]
 examples=['.byte 141,67,0;lea eax,[eax+2];test eax,eax','lea eax,[eax+1];lea eax,[eax+2]','shl eax,1;lea eax,[eax+4];test eax,eax','imul eax,eax,3;lea eax,[eax+10];test eax,eax','xor eax,eax;lea eax,[eax+7];test eax,eax','lea eax,[ebx+7];mov eax,edx','lea eax,[eax+eax*2];shl eax,1;test eax,eax','lea eax,[eax+4];sub eax,2;test eax,eax','lea eax,[eax+2];inc eax;test eax,eax','lea eax,[eax+2];dec eax;test eax,eax','lea eax,[eax+2];neg eax;test eax,eax','lea eax,[eax+2];and eax,0;test eax,eax','lea eax,[eax+2];or eax,-1;test eax,eax']
 for asm in examples:
  old=assemble(asm,32);rows.append(dict(asm=asm,old=old.hex(),alternatives=synthesize(old),installed=False))
 assert any(q['final_proof']['proved'] and not q['strict_proof']['proved'] for r in rows for q in r['alternatives'])
 assert any(q['strict_proof']['proved'] for r in rows for q in r['alternatives'])
 (DEST/'synthetic.json').write_text(json.dumps(dict(examples=rows,generator='Infer affine bit-vector coefficients from evaluated basis points, then prove that inference with SMT; enumerate LEA SIB 1/2/4/8 and factored two-LEA chains from actual coefficients. Preserve optional original suffix and check complete final flags. Strict encoding pass separately preserves each boundary.',installed=0),indent=2)+'\n');print('Sequence synthetic families generated',len(rows),sum(len(r['alternatives']) for r in rows),flush=True)
if __name__=='__main__':fixtures()
