"""Expanded read-only corpus audit. New outputs only; architectural flags remain mandatory."""
import chain_superopt_r1 as S
from common import *
from audit_prefix_legacy16_r1 import env
import capstone as C,capstone.x86_const as X,pefile,gzip,collections,re,time
O=R/'mov-imul-mask-r2';O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
MD=S.MD;Z=S.Z;CACHE={};counts=collections.Counter();rows=[];sources=[]
GPRS=set(S.ALIASES)
def proof(old,new,mode):
 key=hashlib.sha256(bytes([mode])+old+b'|'+new).hexdigest()
 if key in CACHE:return CACHE[key]
 try:x,y=S.execute_chain(old,mode),S.execute_chain(new,mode)
 except (ValueError,KeyError) as e:return dict(accepted=False,error=str(e))
 out=dict(id=key,precondition='true',original_defined_flags=sorted(x.defined),new_defined_flags=sorted(y.defined))
 for name,diff in [('registers',Z.Or(*[x.reg[r]!=y.reg[r] for r in S.REGS])),('defined_flags',Z.Or(*[x.flags[f]!=y.flags[f] if f in y.defined else Z.BoolVal(True) for f in x.defined]))]:
  q=Z.Solver();q.set(timeout=1500);q.add(diff);ans=str(q.check());out[name]=ans
  (O/'proofs'/f'{key}-{name}.smt2').write_text(q.to_smt2())
  if ans=='sat':out[name+'_counterexample']={str(k):str(q.model()[k]) for k in q.model().decls()}
 out['accepted']=out['registers']==out['defined_flags']=='unsat';CACHE[key]=out;return out
def family(n):return S.ALIASES[n][0]
def pure(i):
 return i.mnemonic in S.OPS and all(o.type!=X.X86_OP_MEM for o in i.operands) and all(o.type!=X.X86_OP_REG or i.reg_name(o.reg) in GPRS for o in i.operands)
def audit(code,mode,meta,reader,protected,relocs):
 decoded={};targets=set(protected);rel=set(relocs)
 def ins(k):
  if k not in decoded:
   a,n,_,_=code[k];decoded[k]=next(MD[mode].disasm(reader(a,n),a),None)
  return decoded[k]
 def contiguous(a,b):return all(code[k][0]+code[k][1]==code[k+1][0] and code[k+1][0] not in targets for k in range(a,b))
 def record(a,b,core_end,replacement,kind,detail):
  if not contiguous(a,b):counts['entry_or_gap_rejected']+=1;return
  start=code[a][0];end=code[b][0]+code[b][1]
  if any(v in rel for v in range(start-3,end)):counts['relocation_rejected']+=1;return
  old=reader(start,end-start);tail=reader(code[core_end][0]+code[core_end][1],end-(code[core_end][0]+code[core_end][1]));new=replacement+tail
  if len(new)>=len(old):counts['not_shorter']+=1;return
  result=proof(old,new,mode)
  rows.append(dict(**meta,mode=mode,address=start,end=end,kind=kind,detail=detail,old=old.hex(),new=new.hex(),old_assembly='; '.join(i.mnemonic+' '+i.op_str for i in MD[mode].disasm(old,start)),new_assembly='; '.join(i.mnemonic+' '+i.op_str for i in MD[mode].disasm(new,start)),instructions=b-a+1,bytes_saved=len(old)-len(new),proof=result,code_evidence='cached boundary or legacy linear decode; not yet reachable proof',all_indirect_entries_closed=False,bytes_reused=0,trampolines_removed=0))
  counts[kind]+=1
  return result.get('accepted',False)
 for k,(addr,size,mn,op) in enumerate(code):
  if mn=='mov':
   parts=op.split(', ')
   if len(parts)!=2 or any(x not in GPRS for x in parts):continue
   d,s=parts;i=ins(k)
   if not i or i.operands[0].size not in [2,4] or i.operands[0].size!=i.operands[1].size:continue
   for j in range(k+1,min(k+13,len(code))):
    if not contiguous(k,j):break
    t=ins(j)
    if not t or not pure(t):break
    if t.mnemonic=='imul' and len(t.operands)==3 and t.operands[0].type==t.operands[1].type==X.X86_OP_REG and t.operands[2].type==X.X86_OP_IMM and t.reg_name(t.operands[0].reg)==d and t.reg_name(t.operands[1].reg)==d:
     replacement=reader(addr+size,t.address-addr-size)+asm(f'imul {d},{s},{t.operands[2].imm}',mode)
     record(k,j,j,replacement,'mov-imul',dict(destination=d,source=s,constant=t.operands[2].imm,intermediate_instructions=j-k-1))
     # Longer pure suffixes verify preservation under subsequent operations too.
     for end in [j+1,j+3,j+6]:
      if end>=len(code) or not contiguous(j,end):continue
      if all(ins(x) and pure(ins(x)) for x in range(j+1,end+1)):record(k,end,j,replacement,'mov-imul-context',dict(core_end=t.address+t.size))
     break
    read,write=t.regs_access();rr={family(t.reg_name(x)) for x in read if t.reg_name(x) in GPRS};ww={family(t.reg_name(x)) for x in write if t.reg_name(x) in GPRS}
    if family(d) in rr|ww or family(s) in ww:break
  if mn in ['shl','sal','shr'] and k+1<len(code) and code[k+1][2] in ['shl','sal','shr']:
   a,b=ins(k),ins(k+1)
   if not a or not b or not contiguous(k,k+1):continue
   if len(a.operands)!=2 or len(b.operands)!=2 or a.operands[0].type!=b.operands[0].type or a.operands[0].type!=X.X86_OP_REG or a.operands[1].type!=X.X86_OP_IMM or b.operands[1].type!=X.X86_OP_IMM:continue
   reg=a.reg_name(a.operands[0].reg);width=a.operands[0].size*8;n=a.operands[1].imm&31
   if reg not in GPRS or reg!=b.reg_name(b.operands[0].reg) or n!=(b.operands[1].imm&31) or not 0<n<width:continue
   left=a.mnemonic in ['shl','sal'];right=b.mnemonic=='shr'
   if left!=right:continue
   mask=((1<<(width-n))-1) if left else ((1<<width)-1)^((1<<n)-1)
   variants=[(reg,mask)]
   if not left:
    low16={'eax':'ax','ebx':'bx','ecx':'cx','edx':'dx','esi':'si','edi':'di','ebp':'bp','esp':'sp'}
    low8={'eax':'al','ax':'al','ebx':'bl','bx':'bl','ecx':'cl','cx':'cl','edx':'dl','dx':'dl'}
    if width==32 and n<=16:variants.append((low16[reg],mask&65535))
    if n<=8 and reg in low8:variants.append((low8[reg],mask&255))
   elif width==16 and n<=8 and reg in ['ax','bx','cx','dx']:variants.append((reg[0]+'h',(mask>>8)&255))
   for dest,imm in variants:
    replacement=asm(f'and {dest},{imm}',mode)
    for end in range(k+1,min(k+16,len(code))):
     if end>k+1 and (not contiguous(k,end) or not ins(end) or not pure(ins(end))):break
     accepted=record(k,end,k+1,replacement,'shift-mask',dict(order=a.mnemonic+'-'+b.mnemonic,register=reg,count=n,mask=hex(mask),replacement_register=dest))
     if accepted:break
 if len(decoded)>100000:decoded.clear()
def main():
 began=time.monotonic();modules=json.loads((R/'operand-prefix-r1/candidates.json').read_text())['modules'];dedup=set()
 for ix,m in enumerate(modules):
  path=Path(m['source']);key=(m['sha256'],str(path))
  if key in dedup:continue
  dedup.add(key);assert sha(path)==m['sha256'];c=json.load(gzip.open(D/'xp386-port/arithmetic-386-v30/analysis'/(m['module']+'.cfg.json.gz'),'rt'));p=pefile.PE(path,fast_load=True)
  meta=dict(module=m['module'],source=str(path),sha256=m['sha256'],format='PE');sources.append(meta)
  audit(c['code'],32,meta,p.get_data,c['protected'],c['relocations']);p.close()
  if ix%200==0:print('SCAN PE',ix,'rows',len(rows),flush=True)
 legacy=json.loads((D/'386-direct-kernel-lab/full-audit/instruction-candidates.json').read_text());groups={m['sha256']:m for m in legacy if m['format'] in ['NE','LE','W3']};lite={b:C.Cs(C.CS_ARCH_X86,C.CS_MODE_16 if b==16 else C.CS_MODE_32) for b in [16,32]}
 for v in lite.values():v.skipdata=True
 for ix,(h,m) in enumerate(groups.items()):
  raw=Path(m['path']).read_bytes();assert hashlib.sha256(raw).hexdigest()==h;meta=dict(module=m['name'],source=m['path'],sha256=h,format=m['format']);sources.append(meta)
  for b in env['blocks'](m,raw):
   if any(not isinstance(x,int) for x in b['covered']):counts['legacy_unresolved_fixup_blocks']+=1;continue
   code=list(lite[b['mode']].disasm_lite(b['buffer'],b['base']));targets=set(b['strong'] or [])
   for a,n,mn,op in code:
    if mn.startswith(('j','call','loop')):
     try:targets.add(int(op,16))
     except ValueError:pass
   audit(code,b['mode'],dict(**meta,block=b['label']),lambda a,n:b['buffer'][a-b['base']:a-b['base']+n],targets,b['covered'])
  if ix%200==0:print('SCAN LEGACY',ix,'rows',len(rows),flush=True)
 save(O/'audit.json',dict(sources=sources,rows=rows,counts=dict(counts),unique_proofs=len(CACHE),elapsed_seconds=time.monotonic()-began,scope='All cached pertinent PE modules plus all distinct NE/LE/W3 legacy corpus members; linear matches are not code execution evidence. No original binary changes.'))
 print('DONE',len(sources),len(rows),'accepted local',sum(r['proof'].get('accepted',False) for r in rows),flush=True)
if __name__=='__main__':main()
