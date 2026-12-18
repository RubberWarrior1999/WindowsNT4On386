"""Revisit each of the 119 old alternatives using new MOV/correlation rules."""
from lea_mov_v28 import *
def main():
 DEST.mkdir(exist_ok=True);old=json.loads((ROOT/'prefix-v26/lea32-preconditions/audit.json').read_text());rows=[];count=0
 for site in old['sites']:
  count+=len(site['alternatives']);mode=site['default_mode'];raw=bytes.fromhex(site['old']);contexts=[]
  for path in site.get('context_paths',[]):
   context=b''.join(bytes.fromhex(i['bytes']) for i in path['instructions'] if i['asm'].split()[0] not in ['ja','jae','jb','jbe','je','jne','jg','jge','jl','jle','js','jns','jo','jno','jp','jnp','jmp','jcxz','jecxz'])
   contexts.append(context)
  if not contexts:contexts=[b'']
  proposals=[]
  for context in contexts:
   try:opts=prove_options(raw,mode,context,deep=True)
   except (ValueError,z.Z3Exception):opts=[]
   proposals.append(dict(context=context.hex(),alternatives=opts,branch_scope='No favorable branch condition assumed; unchanged original predicates can only narrow this overapproximation'))
  rows.append(dict(path=site['path'],file_offset=site['file_offset'],old=site['old'],old_asm=site['old_asm'],previous_alternatives=len(site['alternatives']),rooted_code_identity=site['rooted_code_identity'],contexts=proposals,release_approved=False,reason='All original indirect-entry/mode/reference blockers remain; no new byte match overrides them'))
 assert count==119
 delta=z.BitVec('image_delta',32);x=BV(0x12345678,32)+delta;solver=z.Solver();solver.add(x+(-x)!=0);assert solver.check()==z.unsat
 (DEST/'previous-119-review.json').write_text(json.dumps(dict(previous_alternatives_reviewed=count,sites_reviewed=len(rows),sites=rows,modular_relocation_cancellation_UNSAT=True,law='(A+image_delta) + -(A+image_delta) = 0 modulo2^32. This can prove a constant despite nonzero high halves. Literal folding without tracking the relocation delta is rejected.',installed=0),indent=2)+'\n');print('Revisited 119 alternatives and relocation-delta cancellation',flush=True)
if __name__=='__main__':main()
