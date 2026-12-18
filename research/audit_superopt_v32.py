"""Priority-module progression: known extensions, shifts/masks and carry chains."""
from superopt_v32 import *
from arithmetic_lite_v23 import decode_lite,nexts

def main():
 DEST.mkdir(exist_ok=True);paths=sorted((ROOT/'arithmetic-v23/source').iterdir(),key=lambda p:(0 if any(x in p.name for x in ['win32k','gdi32','vga','videoprt']) else 1,p.name));queue=[];reports=[];seen=set()
 for path in paths:
  if not path.is_file():continue
  raw=path.read_bytes();p,d,protected,reach=decode_lite(raw);ends={at+v[0]:at for at,v in d.ins.items()};counts=collections.Counter();picked=collections.Counter();local=[]
  for at,(size,mn,operands) in sorted(d.ins.items()):
   if mn not in ['movzx','movsx','shl','shr','sar','and','adc','sbb','imul']:continue
   counts[mn]+=1
   if mn=='imul' and ',' not in operands:continue
   back=[];pc=at
   for _ in range(12):
    if pc in protected or pc not in ends:break
    previous=ends[pc];item=d[previous]
    if item.mnemonic not in SUPPORTED or (item.mnemonic!='lea' and any(o.type==xc.X86_OP_MEM for o in item.operands)):break
    if any(item.reg_name(r) in ['esp','sp'] for r in item.regs_access()[1]):break
    back.insert(0,item);pc=previous
   target=d[at];context=b''.join(bytes(i.bytes) for i in back);body=context+bytes(target.bytes)
   if len(back)<1:continue
   family='extensions' if mn in ['movzx','movsx'] else 'carry' if mn in ['adc','sbb'] else 'products' if mn=='imul' else 'shifts_masks'
   if picked[family]>=8:continue
   try:
    state=pure(body);candidate=False;evidence={}
    if family=='extensions':
     dest=FAMILIES.get(target.reg_name(target.operands[0].reg),(None,))[0]
     if not dest:continue
     before=pure(context)['regs'][dest];after=state['regs'][dest];bits=known(before);evidence=bits.report()
     same=z.simplify(before==after)
     if z.is_true(same):candidate=True
     elif target.operands[0].reg==target.operands[1].reg or FAMILIES.get(target.reg_name(target.operands[1].reg),(None,))[0]==dest:
      if bits.zero or bits.one or any(i.mnemonic in ['sar','movsx','movzx'] for i in back):
       s=z.Solver();s.set(timeout=60);s.add(before!=after);candidate=s.check()==z.unsat
     if candidate:counts['extension_state_identity']+=1
    elif family=='carry':candidate=True
    elif family=='products':candidate=target.operands[-1].type==X86_OP_IMM
    else:candidate=any(i.mnemonic==mn or i.mnemonic in ['and','shr','shl','sar'] for i in back[-3:])
    if not candidate:continue
    # Retain up to three following pure operations, where flags may be consumed
    # or overwritten. Never infer that final flags are dead without the suffix.
    suffix=[];pc=at+size
    for _ in range(3):
     if pc in protected or pc not in d:break
     i=d[pc]
     try:pure(bytes(i.bytes))
     except (ValueError,z.Z3Exception):break
     suffix.append(i);pc+=i.size
    body+=b''.join(bytes(i.bytes) for i in suffix);key=path.name,pc-len(body),body
    if key in seen:continue
    seen.add(key);picked[family]+=1;entry=dict(module=path.name,source_sha256=core.sha(raw),location=at-len(context),target_rva=at,family=family,old=body.hex(),default_mode=32,
      rooted_decode_evidence=all(at-len(context)+i.address in reach for i in instructions(body)),references_certified=False,extension_known_bits=evidence,frequency_profile='pending dynamic capture',installed=False)
    local.append(entry);queue.append(entry)
   except (ValueError,z.Z3Exception):counts['unsupported_context']+=1
  reports.append(dict(module=path.name,sha256=core.sha(raw),counts=dict(counts),queued=len(local),families=dict(picked)));print('v32 priority',path.name,dict(picked),flush=True)
 (DEST/'priority-inventory.json').write_text(json.dumps(dict(modules=reports,queue=len(queue),complete_for_priority_modules=True,per_module_per_family_budget=8,decoded_candidates_not_automatic_code_proof=True,installed=0),indent=2)+'\n');(DEST/'queue.json').write_text(json.dumps(queue,indent=2)+'\n')
 results=[]
 for n,r in enumerate(queue):
  try:r.update(synthesize(bytes.fromhex(r['old']),include_reference=r['family']=='products'))
  except (ValueError,z.Z3Exception) as e:r['error']=str(e);r['alternatives']=[]
  results.append(r);(DEST/'candidates.json').write_text(json.dumps(results,indent=2)+'\n');print('v32 solve',n+1,len(queue),r['module'],r['family'],len(r['alternatives']),flush=True)
if __name__=='__main__':main()
