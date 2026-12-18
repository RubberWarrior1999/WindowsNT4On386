"""Certify a contiguous tail behind an existing moved unconditional JMP.

Real PE admission is intentionally closed-world and rejects unresolved indirect
transfers. Potential arithmetic byte savings are never automatically free space.
"""
from superopt_v32 import *
import hashlib,struct
from arithmetic_lite_v23 import decode_lite

def certificate(old,new_prefix,block_start,CPU,source_sha,entries=(),relocations=(),closed_world=False,controlled=False,RX=False,module='fixture',function='f'):
 reasons=[];ins=instructions(old);terminal=ins[-1]
 if terminal.mnemonic!='jmp' or len(terminal.operands)!=1 or terminal.operands[0].type!=X86_OP_IMM or terminal.size!=5:reasons.append('complete block must end with existing JMP rel32')
 if not closed_world:reasons.append('indirect/external reference closure not certified')
 if not RX:reasons.append('executable read-only page contract not certified')
 if block_start//4096!=(block_start+len(old)-1)//4096:reasons.append('block crosses instruction-fetch page boundary')
 if any(block_start<x<block_start+len(old) for x in entries):reasons.append('interior entry/shared reference')
 if any(block_start-3<x<block_start+len(old) for x in relocations):reasons.append('relocation field intersects moved code')
 p=None;new=None
 if not reasons:
  target=terminal.operands[0].imm
  if 0<=target<len(old):reasons.append('terminator targets inside old block')
  try:p=proof(old[:-5],new_prefix)
  except (ValueError,z.Z3Exception):p=dict(proved=False)
  if not p.get('proved'):reasons.append('full register/defined-flag proof missing')
  new=new_prefix+b'\xe9'+struct.pack('<I',(target-(len(new_prefix)+5))&0xffffffff)
  if len(new)>=len(old):reasons.append('no recoverable contiguous tail')
 data=dict(certified=not reasons,reasons=reasons,CPU=CPU,source_sha256=source_sha,module=module,function=function,block_start=block_start,block_end=block_start+len(old),old=old.hex(),replacement=new.hex() if new else None,
  free_start=block_start+len(new) if new and not reasons else None,free_end=block_start+len(old) if not reasons else None,bytes=len(old)-len(new) if new and not reasons else 0,
  references_certified=closed_world and not any(block_start<x<block_start+len(old) for x in entries),unreachable_after_rewrite=not reasons,permissions_preserved=RX,
  proof=p,controlled_test_only=controlled,Performance_internal_debug_boundaries_may_change=True,requires_combined_sequence_measurement=True,binary_written=False)
 data['certificate_sha256']=hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest();return data

def audit_real():
 rows=[];cache={}
 for r in json.loads((DEST/'candidates.json').read_text()):
  if not r.get('alternatives'):continue
  key=r['module']
  if key not in cache:
   data=(ROOT/'arithmetic-v23/source'/key).read_bytes();p,d,protected,reach=decode_lite(data);indirect=[pc for pc,(_,mn,ops) in d.ins.items() if mn in ['jmp','call'] and ('[' in ops or not ops.startswith('0x'))];relocs=[f.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in b.entries if f.type==3];cache[key]=(p,d,protected,indirect,relocs)
  p,d,protected,indirect,relocs=cache[key];old=bytes.fromhex(r['old']);end=r['location']+len(old);q=d.get(end);has_terminal=bool(q and q.mnemonic=='jmp' and q.size==5 and q.operands[0].type==X86_OP_IMM)
  for n,a in enumerate(r['alternatives']):
   if a['bytes_saved']<=0:continue
   if has_terminal:
    block=old+bytes(q.bytes);sec=p.get_section_by_rva(r['location']);RX=bool(sec.Characteristics&0x20000000 and not sec.Characteristics&0x80000000)
    cert=certificate(block,bytes.fromhex(a['new']),r['location'],'am386-dx40',r['source_sha256'],protected,relocs,closed_world=not indirect and r['rooted_decode_evidence'],RX=RX,module=key,function=hex(r['location']))
   else:cert=dict(certified=False,reasons=['window does not cover an existing non-fallthrough JMP block terminator; no packing proof'],bytes=0)
   rows.append(dict(module=key,rva=r['location'],alternative=n,source_sha256=r['source_sha256'],potential_bytes=a['bytes_saved'],certificate=cert,unresolved_indirect_transfers=len(indirect),installed=False))
 (DEST/'space-certification.json').write_text(json.dumps(dict(real_candidates=rows,certified_real_bytes=sum(r['certificate']['bytes'] for r in rows),potential_counts_may_overlap=True,reused_bytes=0,helpers_reintegrated=0,policy='Never count raw savings, padding or unclassified reservations as usable space. One contiguous certified zone and a concrete placement are required.'),indent=2)+'\n');print('Real space certification',len(rows),'options; certified bytes',sum(r['certificate']['bytes'] for r in rows),flush=True)

def test():
 prefix=assemble('lea eax,[eax+1];lea eax,[eax+2];test eax,eax',32);old=prefix+b'\xe9'+struct.pack('<i',0x80-(len(prefix)+5));new=assemble('lea eax,[eax+3];test eax,eax',32)
 good=certificate(old,new,0x1000,'am386-dx40','private-ROM',closed_world=True,controlled=True,RX=True);assert good['certified'] and good['bytes']==3
 bad=certificate(old,new,0x1000,'am386-dx40','private-ROM',entries=[0x1003],closed_world=True,controlled=True,RX=True);assert not bad['certified']
 unknown=certificate(old,new,0x1000,'am386-dx40','private-ROM',controlled=True,RX=True);assert not unknown['certified']
 page=certificate(old,new,0x1ffc,'am386-dx40','private-ROM',closed_world=True,controlled=True,RX=True);assert not page['certified']
 backward_old=prefix+b'\xe9'+struct.pack('<I',(-16-(len(prefix)+5))&0xffffffff);backward=certificate(backward_old,new,0x1000,'am386-dx40','private-ROM',closed_world=True,controlled=True,RX=True);assert backward['certified'] and instructions(bytes.fromhex(backward['replacement']))[-1].operands[0].imm&0xffffffff==instructions(backward_old)[-1].operands[0].imm&0xffffffff
 (DEST/'space-tests.json').write_text(json.dumps(dict(passed=True,controlled_positive=good,interior_reference_rejected=bad,unknown_indirect_rejected=unknown,page_crossing_rejected=page,backward_branch_preserved=backward,OS_certificate_not_inferred_from_ROM=True),indent=2)+'\n');print('Contiguous space tests passed',flush=True)
if __name__=='__main__':test();audit_real()
