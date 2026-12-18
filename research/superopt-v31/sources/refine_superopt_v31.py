"""Shrink proved context dependencies; do not assume they are reachable code."""
from superopt_v31 import *

def main():
 rows=[];seen=set()
 for r in json.loads((DEST/'candidates.json').read_text()):
  for q in r.get('alternatives',[]):
   old,new=bytes.fromhex(r['old']),bytes.fromhex(q['new']);start=r['location']
   while True:
    a,b=instructions(old),instructions(new)
    if len(a)<2 or len(b)<2 or bytes(a[0].bytes)!=bytes(b[0].bytes):break
    size=a[0].size
    if not proof(old[size:],new[size:])['proved']:break
    old,new=old[size:],new[size:];start+=size
   while True:
    a,b=instructions(old),instructions(new)
    if len(a)<2 or len(b)<2 or bytes(a[-1].bytes)!=bytes(b[-1].bytes):break
    size=a[-1].size
    if not proof(old[:-size],new[:-size])['proved']:break
    old,new=old[:-size],new[:-size]
   key=r['sha256'],start,old,new
   if key in seen:continue
   seen.add(key);rows.append(dict(path=r['path'],sha256=r['sha256'],rva=start,old=old.hex(),new=new.hex(),
    old_asm=[i.mnemonic+' '+i.op_str for i in instructions(old)],new_asm=[i.mnemonic+' '+i.op_str for i in instructions(new)],
    proof=proof(old,new),source_window_rva=r['location'],minimal_under_greedy_prefix_suffix_deletion=True,
    code_identity_proved=False,all_indirect_references_certified=False,bytes_recovered_in_binary=0,installed=False))
 (DEST/'minimal-contexts.json').write_text(json.dumps(rows,indent=2)+'\n');print('Distinct minimized context-dependent transformations',len(rows),flush=True)
if __name__=='__main__':main()
