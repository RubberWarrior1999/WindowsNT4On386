"""Code evidence and reference fences; symbolic identity alone is insufficient."""
from superopt_v31 import *
import bisect

def main():
 rows=json.loads((DEST/'candidates.json').read_text());modules={};reports=[]
 for row in rows:
  if not row.get('alternatives'):continue
  sha=row['sha256']
  if sha not in modules:
   path=next(p for p in [ROOT/d/(sha+'.bin') for d in ['prefix-v26/binary-cache','lea-mov-v28/binary-cache','lea-sequence-v29/binary-cache']] if p.exists());data=path.read_bytes()
   if row['format']!='PE32-x86':continue
   p,d,protected,reach=decode_lite(data);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not e.forwarder};strong=set();todo=list(roots)
   while todo:
    at=todo.pop()
    if at in strong or at not in d:continue
    strong.add(at);todo.extend(nexts(d[at]))
   fixes=[f.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in block.entries if f.type==3]
   modules[sha]=(data,p,d,protected,strong,fixes)
  data,p,d,protected,strong,fixes=modules[sha];start=row['location'];old=bytes.fromhex(row['old']);end=start+len(old);pcs=[start+i.address for i in instructions(old)]
  code=all(pc in strong and d.ins[pc][0]==i.size for pc,i in zip(pcs,instructions(old)))
  protectedinside=sorted(t for t in protected if start<t<end);relocs=[r for r in fixes if r<end and r+4>start];rawrefs=[]
  # Deliberately conservative unaligned interior pointers. False positives
  # remain held, never silently discarded as data/noise.
  for target in range(start+1,end):
   for kind,value in [('VA',p.OPTIONAL_HEADER.ImageBase+target),('RVA',target)]:
    pattern=(value&0xffffffff).to_bytes(4,'little');at=data.find(pattern)
    if at>=0:rawrefs.append(dict(target=target,kind=kind,file_offset=at))
  reports.append(dict(path=row['path'],sha256=sha,rva=start,end_rva=end,old=row['old'],alternatives=row['alternatives'],
   entry_export_CFG_code_evidence=code,interior_protected_entries=protectedinside,relocations_overlapping=relocs,raw_interior_pointer_hits=rawrefs,
   indirect_reference_completeness=False,
   status='held: instruction layout/indirect references and per-CPU whole-window timing remain mandatory',
   approved_for_binary=False,bytes_physically_recovered=0,trampolines_removed=0))
 (DEST/'admission.json').write_text(json.dumps(dict(sites=reports,approved=0,scope='Conservative partial reference audit; no claim that absence of raw patterns proves absence of computed references. No layout rewrite or hole certification performed.'),indent=2)+'\n')
 print('Code/reference audit completed',len(reports),'sites; no promotion',flush=True)
if __name__=='__main__':main()
