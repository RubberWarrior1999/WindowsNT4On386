"""Priority full-LEA symbolic propagation; proof is separate from admission."""
from lea_mov_v28 import *

def main():
 folder=DEST/'priority';folder.mkdir(exist_ok=True);summary=collections.Counter();reports=[]
 paths=sorted((OUT/'source').glob('*'),key=lambda p:(0 if any(s in p.name for s in ['win32k','vga','videoprt','gdi32','user32']) else 1,p.name))
 for path in paths:
  if not path.is_file():continue
  print('Starting module',path.name,flush=True)
  data=path.read_bytes();p,d,protected,reach=decode_lite(data);ends={a+n:a for a,(n,*_) in d.ins.items()};rows=[];counts=collections.Counter();pred=collections.defaultdict(set);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not e.forwarder};strong=set();todo=list(roots)
  while todo:
   at=todo.pop()
   if at in strong or at not in d:continue
   strong.add(at);todo.extend(nexts(d[at]))
  for pc in strong:
   i=d[pc]
   for target in ([pc+i.size] if i.group(CS_GRP_CALL) else nexts(i)):
    if target in strong:pred[target].add(pc)
  relocs=[f.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in block.entries if f.type==3]
  for pc,(size,mn,ops) in sorted(d.ins.items()):
   if mn!='lea':continue
   counts['LEA']+=1;i=d[pc];raw=bytes(i.bytes);back=[];at=pc
   if pc not in strong:counts['code_identity_not_established']+=1
   for _ in range(12):
    if at in protected or at not in ends:break
    prev=ends[at]
    if at in strong and pred[at]!={prev}:break
    q=d[prev]
    if q.group(CS_GRP_JUMP) or q.group(CS_GRP_CALL):break
    try:execute(bytes(q.bytes))
    except (ValueError,z.Z3Exception):break
    back.insert(0,q);at=prev
   context=b''.join(bytes(q.bytes) for q in back);qualified=[];rejected=[]
   for option in prove_options(raw,32,context,deep=True):
    if option['proof']['proved']:
     # Shrink actual predecessor dependencies while retaining strict state
     # equality at every remaining instruction boundary.
     best=context;start=pc-len(context);proof=option['proof']
     for n in range(1,len(back)+1):
      tail=b''.join(bytes(q.bytes) for q in back[n:]);test=pure_step_proof(tail,raw,bytes.fromhex(option['bytes']),32)
      if not test['proved']:break
      best=tail;start=pc-len(best);proof=test
     dependency=[r for r in relocs if start<=r<pc]
     within=[r for r in relocs if pc<=r<pc+size]
     new=instructions(bytes.fromhex(option['bytes']))[0]
     relocation_map=[];relocation_ok=not dependency
     for r in within:
      good=(r==pc+i.disp_offset and i.disp_size==4 and r==pc+new.imm_offset and new.imm_size==4 and bytes(i.bytes)[i.disp_offset:i.disp_offset+4]==bytes(new.bytes)[new.imm_offset:new.imm_offset+4])
      relocation_map.append(dict(rva=r,old_field='disp32',new_field='imm32',same_field=good));relocation_ok&=good
     item=dict(option);item.update(proof=proof,module=path.name,rva=pc,end_rva=pc+size,original=raw.hex(),original_asm=text(i),context_rva=start,context=best.hex(),context_asm=[text(q) for q in instructions(best)],entry_export_CFG_rooted=pc in strong and all(pc-len(best)+q.address in strong for q in instructions(best)),prefix_relocation_dependencies=dependency,target_relocations=relocation_map,relocation_gate=relocation_ok,source_sha256=core.sha(data),release_approved=False);qualified.append(item)
    else:
     counts['rejected_alternatives']+=1
     if len(rejected)<3:rejected.append(option)
   counts['symbolically_proved_alternatives']+=len(qualified);counts['symbolically_proved_sites']+=bool(qualified)
   if qualified or (i.operands[1].mem.disp==0x4e):rows.append(dict(rva=pc,original=raw.hex(),asm=text(i),context=context.hex(),rooted_code=pc in strong,qualified=qualified,rejected_examples=rejected))
  result=dict(module=path.name,source_sha256=core.sha(data),counts=dict(counts),sites=rows,installed=False,scope='Up to 12 preceding supported straight-line instructions, stopped at entries/branches/calls or alternate predecessor. All boundaries/GPR bits/defined flags compared. Constants, known upper bits and algebraic correlations use actual predecessor bytes; source relocation dependencies fail closed unless separately proven.')
  (folder/(path.name+'.json')).write_text(json.dumps(result,indent=2)+'\n');reports.append(result);summary.update(counts);print(path.name,dict(counts),flush=True)
 (folder/'summary.json').write_text(json.dumps(dict(counts=dict(summary),modules=len(reports),installed=0,complete=True),indent=2)+'\n')
if __name__=='__main__':main()
