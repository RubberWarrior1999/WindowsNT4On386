"""Path-sensitive LEA32 audit. Local facts never override unresolved entries."""
from address_prefix_v26 import *
from capstone import CS_MODE_16,CS_GRP_RET
DEST=ROOT/'prefix-v26/lea32-preconditions'

def ne_graph(data):
 n=int.from_bytes(data[0x3c:0x40],'little');u=lambda x:struct.unpack_from('<H',data,n+x)[0];segments={};roots=collections.defaultdict(set);relocations=[];entries={};ordinal=1;at=n+u(4);end=at+u(6)
 while at<end:
  count=data[at];at+=1
  if not count:break
  typ=data[at];at+=1
  for _ in range(count):
   if typ==0:ordinal+=1;continue
   if typ==255:flags,res,seg,off=struct.unpack_from('<BHBH',data,at);at+=6
   else:flags,off=struct.unpack_from('<BH',data,at);at+=3;seg=typ
   entries[ordinal]=(seg,off);roots[seg].add(off);ordinal+=1
 roots[u(0x16)].add(u(0x14));shift=u(0x32)
 for seg in range(1,u(0x1c)+1):
  sector,size,flags,minimum=struct.unpack_from('<4H',data,n+u(0x22)+8*(seg-1));size=size or 65536
  if not sector:continue
  fileoff=sector<<shift
  if not flags&1 and not flags&8:segments[seg]=dict(file_offset=fileoff,size=size,flags=flags,mode=32 if flags&0x2000 else 16,bytes=data[fileoff:fileoff+size])
  if flags&0x100:
   p=fileoff+size;count=struct.unpack_from('<H',data,p)[0];assert p+2+8*count<=len(data)
   for j in range(count):
    srctype,rflags,source,t1,t2=struct.unpack_from('<BBHHH',data,p+2+8*j);q=dict(segment=seg,source_offset=source,source_type=srctype,flags=rflags,target1=t1,target2=t2)
    if rflags&3==0:
     target=entries.get(t2) if t1&255==255 else (t1&255,t2)
     if target:roots[target[0]].add(target[1]);q['internal_target']=target
    relocations.append(q)
 graphs={}
 for seg,s in segments.items():
  md=Cs(CS_ARCH_X86,CS_MODE_32 if s['mode']==32 else CS_MODE_16);md.detail=True;ins={};todo=list(roots[seg]);unknown=[]
  while todo:
   pc=todo.pop()
   if pc in ins or not 0<=pc<s['size']:continue
   i=next(md.disasm(s['bytes'][pc:pc+15],pc,count=1),None)
   if not i:continue
   ins[pc]=i
   if i.group(CS_GRP_RET) or i.mnemonic in ['iret','iretd','hlt','int3']:continue
   if i.group(CS_GRP_JUMP):
    if len(i.operands)==1 and i.operands[0].type==X86_OP_IMM:todo.append(i.operands[0].imm)
    else:unknown.append(dict(rva=pc,asm=text(i)))
    if i.mnemonic not in ['jmp','ljmp']:todo.append(pc+i.size)
   elif i.group(CS_GRP_CALL):
    todo.append(pc+i.size)
    if len(i.operands)==1 and i.operands[0].type==X86_OP_IMM:roots[seg].add(i.operands[0].imm);todo.append(i.operands[0].imm)
   else:todo.append(pc+i.size)
  graphs[seg]=dict(segment=s,instructions=ins,roots=roots[seg],unresolved_jumps=unknown)
 return dict(graphs=graphs,relocations=relocations,entry_count=len(entries),NE_target=data[n+0x36],scope='Known NE entry table, CS:IP and internal relocation targets. Raw far/indirect targets remain unresolved; no all-entry certification is inferred.')

def edges(ins):
 pred=collections.defaultdict(set)
 for at,i in ins.items():
  if i.group(CS_GRP_CALL):out=[at+i.size]
  elif i.group(CS_GRP_RET):out=[]
  elif i.group(CS_GRP_JUMP):out=([i.operands[0].imm] if len(i.operands)==1 and i.operands[0].type==X86_OP_IMM else [])+([] if i.mnemonic in ['jmp','ljmp'] else [at+i.size])
  else:out=[at+i.size]
  for q in out:
   if q in ins:pred[q].add(at)
 return pred

def dominators(ins,pred,roots):
 nodes=sorted(ins);index={n:k for k,n in enumerate(nodes)};allbits=(1<<len(nodes))-1;roots=set(roots)&set(nodes)
 dom={n:(1<<index[n] if n in roots or not pred[n] else allbits) for n in nodes}
 for iteration in range(1000):
  changed=False
  for n in nodes:
   if n in roots or not pred[n]:continue
   value=allbits
   for p in pred[n]:value&=dom[p]
   value|=1<<index[n]
   if value!=dom[n]:dom[n]=value;changed=True
  if not changed:return dom,index,iteration+1
 raise ValueError('Known-CFG dominator convergence limit')

def paths(ins,pred,roots,target,maxdepth=24,limit=64):
 result=[];overflow=False
 def walk(at,tail,seen):
  nonlocal overflow
  if len(result)>=limit:overflow=True;return
  if at in roots or not pred[at] or len(tail)>=maxdepth:
   result.append(dict(nodes=tail,cut=at,reason='entry/root' if at in roots else 'unknown initial state at bounded cut'));return
  for p in pred[at]:
   i=ins[p]
   if p in seen:result.append(dict(nodes=tail,cut=at,reason='loop backedge cut: arbitrary input state'));continue
   if i.group(CS_GRP_CALL):result.append(dict(nodes=tail,cut=at,reason='call return: arbitrary state, no invented ABI range'));continue
   if i.group(CS_GRP_JUMP):
    if i.mnemonic not in ['jmp','ja','jae','jb','jbe','je','jne','jg','jge','jl','jle','js','jns','jo','jno','jp','jnp','jcxz','jecxz']:
     result.append(dict(nodes=tail,cut=at,reason='unsupported control transfer'));continue
   else:
    try:execute(bytes(i.bytes),MODE[0])
    except (ValueError,z.Z3Exception):result.append(dict(nodes=tail,cut=at,reason='unsupported instruction: '+text(i)));continue
   walk(p,[(p,at)]+tail,seen|{p})
 walk(target,[],{target});return result,overflow

MODE=[32]
def branch(i,state):
 f=state['flags'];r=state['regs'];cf,zf,sf,of,pf=[f[k] for k in ['CF','ZF','SF','OF','PF']]
 return {'ja':z.And(z.Not(cf),z.Not(zf)),'jae':z.Not(cf),'jb':cf,'jbe':z.Or(cf,zf),'je':zf,'jne':z.Not(zf),'jg':z.And(z.Not(zf),sf==of),'jge':sf==of,'jl':sf!=of,'jle':z.Or(zf,sf!=of),'js':sf,'jns':z.Not(sf),'jo':of,'jno':z.Not(of),'jp':pf,'jnp':z.Not(pf),'jcxz':z.Extract(15,0,r['ecx'])==0,'jecxz':r['ecx']==0}[i.mnemonic]

def path_proof(ins,path,old,new,mode):
 assert instructions(old,mode)[0].mnemonic=='lea','This path checker has no changed-memory-instruction model'
 context=b'';conditions=[];branches=[]
 for pc,nextpc in path['nodes']:
  i=ins[pc]
  if i.group(CS_GRP_JUMP):
   if i.mnemonic=='jmp':continue
   state=execute(context,mode);cond=branch(i,state);taken=nextpc==i.operands[0].imm;conditions.append(cond if taken else z.Not(cond));branches.append(dict(rva=pc,asm=text(i),taken=taken))
  else:context+=bytes(i.bytes)
 a,b=execute(context+old,mode),execute(context+new,mode);s=z.Solver();s.set(timeout=1500);s.add(*conditions);feasible=s.check()
 if feasible!=z.sat:return dict(status='infeasible_path' if feasible==z.unsat else 'unknown',context=context.hex(),branches=branches)
 x,y=a['states'][-1],b['states'][-1];assert x[3]==y[3];diff=z.Or(*([x[1][r]!=y[1][r] for r in GPRS]+[x[2][f]!=y[2][f] for f in FLAGS if f not in x[3]]));s.add(diff);result=s.check()
 return dict(status='proved_on_path' if result==z.unsat else 'counterexample' if result==z.sat else 'unknown',context=context.hex(),context_asm=[text(i) for i in instructions(context,mode)],branches=branches,cut=path['cut'],cut_reason=path['reason'],counterexample={str(d):str(s.model()[d]) for d in s.model().decls()} if result==z.sat else None,scope='All 256 GPR bits and defined flags at changed instruction; preceding instructions and branches remain byte-original. Unknown entry/call/loop inputs are arbitrary. No arbitrary zero-high assumptions.')

def proposals(raw,mode):
 result={bytes.fromhex(q['bytes']):q for q in variants(raw,mode)};i=instructions(raw,mode)[0];a=i.operands
 if i.mnemonic!='lea' or a[0].size!=4:return list(result.values())
 # Enumerate every legal native16 EA, including correlated registers not
 # literally named in the original 32-bit EA. Actual path proof must justify.
 if mode==16:
  mem=a[1].mem;disps={0,mem.disp,((mem.disp+32768)&65535)-32768};forms=['bx+si','bx+di','bp+si','bp+di','bx','bp','si','di']
  for src in forms:
   for disp in disps:
    try:code=assemble(f'lea {i.reg_name(a[0].reg)},[{src}{disp:+d}]',16)
    except KsError:continue
    q=instructions(code,16)[0]
    if q.modrm_offset:
     off=q.modrm_offset;ds=code[q.disp_offset:q.disp_offset+q.disp_size] if q.disp_size else b''
     for mr,sb,dd in ea_variants(q.modrm,None,ds,2):
      new=code[:off]+bytes([mr])+dd
      if len(new)==len(raw) and 0x67 not in instructions(new,16)[0].prefix:result[new]=dict(bytes=new.hex(),asm=text(instructions(new,16)[0]),rule='Enumerated native16 EA; register correlations must be established by code')
 return list(result.values())

def main():
 DEST.mkdir(exist_ok=True);idx=load_index=json.loads((ROOT/'prefix-v26/inventory-index.json').read_text());allrows=[];cache={};summary=collections.Counter()
 for x in idx:
  if x.get('duplicate_of') or not x.get('report'):continue
  inv=json.loads(Path(x['report']).read_text());matches=[q for q in inv['instructions'] if q['mnemonic']=='lea' and q['address_67']]
  if not matches:continue
  data=(ROOT/'prefix-v26/binary-cache'/(x['sha256']+'.bin')).read_bytes();ne=ne_graph(data) if inv['format']=='NE' else None
  for q in matches:
   raw=bytes.fromhex(q['bytes']);mode=q['default_operand_bits'];i=instructions(raw,mode)[0];summary['raw_sites']+=1;summary['destination32' if i.operands[0].size==4 else 'destination16']+=1;opts=proposals(raw,mode);row=dict(path=x['path'],source_sha256=x['sha256'],file_offset=q['file_offset'],default_mode=mode,old=raw.hex(),old_asm=text(i),destination_bits=i.operands[0].size*8,alternatives=[],installed=False)
   if ne:
    rg=inv['ranges'][q['range_index']];seg=int(rg['label'].split(';')[0].split()[-1]);g=ne['graphs'].get(seg);pc=q['file_offset']-rg['file_offset'];ins=g['instructions'] if g else {};roots=g['roots'] if g else set();unresolved=g['unresolved_jumps'] if g else [];row.update(segment=seg,segment_offset=pc,NE_entry_count=ne['entry_count'],internal_relocations=len(ne['relocations']),unresolved_segment_jumps=unresolved,mode_descriptor_not_verified=True)
   elif inv['format']=='PE32-x86':
    p,d,protected,reach=decode_lite(data);pc=p.get_rva_from_offset(q['file_offset']);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if not e.forwarder};seen=set();todo=list(roots)
    while todo:
     at=todo.pop()
     if at in seen or at not in d:continue
     seen.add(at);todo.extend(nexts(d[at]))
    ins={at:d[at] for at in seen};unresolved=[dict(rva=at,asm=text(j)) for at,j in ins.items() if j.group(CS_GRP_JUMP) and (not j.operands or j.operands[0].type!=X86_OP_IMM)];row.update(rva=pc)
   else:pc=0;ins={};roots=set();unresolved=[]
   proved_code=pc in ins and bytes(ins[pc].bytes)==raw;row['rooted_code_identity']=proved_code
   if i.operands[0].size==4:
    row['minimal_condition_for_same_affine_low16_terms']='For congruent low16 affine terms, unsigned32(the full 32-bit EA) <= 65535 is necessary and sufficient. Different native register combinations additionally require the exact register-correlation formula in each alternative. This condition is discovered, not presumed established by code.'
   if not proved_code:summary['code_identity_not_established']+=1;row['release_blocker']='Raw decode is not an entry/export/internal-relocation-rooted instruction; no context facts asserted as executable code.'
   if not opts:summary['no_exact_length_alternative']+=1
   if proved_code:
    MODE[0]=mode;pred=edges(ins);pp,overflow=paths(ins,pred,roots,pc);row['path_count']=len(pp);row['path_bound_exceeded']=overflow;row['known_direct_predecessors']=sorted(pred[pc]);row['unresolved_indirect_entries']=bool(unresolved)
    dom,bits,steps=dominators(ins,pred,roots);row['dominators_in_known_CFG']=[n for n in sorted(ins) if dom[pc]&(1<<bits[n])];row['dominator_iterations']=steps;row['dominator_scope']='Known entry/relocation/direct edges only; unresolved indirect entries are a separate release blocker.'
    row['context_paths']=[dict(cut=p['cut'],reason=p['reason'],instructions=[dict(rva=at,bytes=bytes(ins[at].bytes).hex(),asm=text(ins[at]),next_rva=nxt) for at,nxt in p['nodes']]) for p in pp]
   for option in opts:
    new=bytes.fromhex(option['bytes']);unconditional=equivalent(raw,new,mode);item=dict(new=option['bytes'],new_asm=option['asm'],rule=option['rule'],unconditional=unconditional,paths=[])
    aa,bb=execute(raw,mode),execute(new,mode);dest=FAMILIES[i.reg_name(i.operands[0].reg)][0];wp=z.simplify(aa['regs'][dest]==bb['regs'][dest]);item['exact_register_equivalence_precondition_SMT']=wp.sexpr();item['condition_scope']='Necessary and sufficient full destination equality for this pure LEA alternative; all other registers/flags must separately remain unchanged. It is not assumed true merely because it is satisfiable.'
    if proved_code:
     for path in pp:
      try:item['paths'].append(path_proof(ins,path,raw,new,mode))
      except (ValueError,z.Z3Exception) as e:item['paths'].append(dict(status='model_unsupported',detail=str(e)))
     statuses=[r['status'] for r in item['paths'] if r['status']!='infeasible_path'];item['all_known_CFG_paths_proved']=bool(statuses) and all(s=='proved_on_path' for s in statuses) and not overflow
     if item['all_known_CFG_paths_proved']:summary['alternatives_all_known_paths_proved']+=1
    item['release_approved']=False;item['release_reason']='Unresolved indirect/mode/reference gates or value counterexamples; no partial-path fact permits integration.';row['alternatives'].append(item)
   summary['alternatives']+=len(opts);allrows.append(row);print(x['path'],hex(q['file_offset']),'code',proved_code,'options',len(opts),'paths',row.get('path_count'),flush=True)
 (DEST/'audit.json').write_text(json.dumps(dict(counts=dict(summary),sites=allrows,installed=0,analysis='Bounded backward symbolic paths (24 instructions, 64 paths), branch predicates, arbitrary state after calls/unsupported operations/backedges; all known roots considered. Unresolved indirect entries or NE mode descriptors prohibit release even if known paths prove.',primary_structure_reference='https://raw.githubusercontent.com/open-watcom/open-watcom-v2/master/bld/watcom/h/exeos2.h'),indent=2)+'\n')

if __name__=='__main__':main()
