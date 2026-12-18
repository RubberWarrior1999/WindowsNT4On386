"""All-media candidate code/relocation/reference census; timing is a hard gate."""
from lea_mov_v28 import *
import bisect
def pe_identity(data):
 p=pefile.PE(data=data,fast_load=True);p.parse_data_directories(directories=[0,5]);ins={};md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
 for s in p.sections:
  if s.Characteristics&0x20000000:
   for a,n,m,o in md.disasm_lite(s.get_data(),s.VirtualAddress):
    if m!='.byte':ins[a]=(n,m,o)
 roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not e.forwarder};seen=set();todo=list(roots);direct=[];unknown=[]
 while todo:
  at=todo.pop()
  if at in seen or at not in ins:continue
  seen.add(at);size,m,ops=ins[at]
  if m.startswith('ret') or m in ['iret','iretd','int','int3','hlt','ud2','ljmp','lcall']:continue
  if m!='jmp':todo.append(at+size)
  if m.startswith('j') or m.startswith('loop') or m=='call':
   try:target=int(ops,16)&0xffffffff;todo.append(target);direct.append((at,target))
   except ValueError:
    if m=='jmp':unknown.append(at)
 fixes=[q.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for q in b.entries if q.type==3]
 return p,ins,seen,direct,unknown,fixes

def main():
 DEST.mkdir(exist_ok=True);reports=DEST/'admission';reports.mkdir(exist_ok=True);counts=collections.Counter();allrows=[]
 paths=list((DEST/'inventory').glob('*.json'))
 for n,path in enumerate(paths):
  inventory=json.loads(path.read_text());candidates=[r for r in inventory['sites'] if any(q['proof']['proved'] for q in r['alternatives'])]
  if not candidates:continue
  sha=inventory['sha256'];source=next(p for p in [ROOT/'prefix-v26/binary-cache'/(sha+'.bin'),DEST/'binary-cache'/(sha+'.bin')] if p.exists());data=source.read_bytes();rows=[]
  if inventory['format']=='PE32-x86':
   p,ins,seen,direct,unknown,fixes=pe_identity(data);byat={p.get_rva_from_offset(r['file_offset']):r for r in candidates};interior={}
   for at,r in byat.items():
    for target in range(at+1,at+len(bytes.fromhex(r['bytes']))):interior.setdefault(target,[]).append(at)
   refs=collections.defaultdict(list)
   for a,target in direct:
    for at in interior.get(target,[]):refs[at].append(dict(kind='direct transfer',source=a,target=target))
   for f in fixes:
    target=int.from_bytes(p.get_data(f,4),'little')-p.OPTIONAL_HEADER.ImageBase
    for at in interior.get(target,[]):refs[at].append(dict(kind='HIGHLOW pointer',source=f,target=target))
   for off in range(len(data)-3):
    value=int.from_bytes(data[off:off+4],'little')
    for target,kind in [(value,'raw RVA'),(value-p.OPTIONAL_HEADER.ImageBase,'raw VA')]:
     for at in interior.get(target,[]):refs[at].append(dict(kind=kind,file_offset=off,target=target,unresolved=True))
   for at,r in byat.items():
    old=instructions(bytes.fromhex(r['bytes']),r['default_mode'])[0];actual=at in seen and at in ins and ins[at][0]==len(bytes(old.bytes));counts['candidate_sites']+=1;counts['direct_entry_export_code_sites']+=actual
    for q in r['alternatives']:
     if not q['proof']['proved']:continue
     new=instructions(bytes.fromhex(q['bytes']),r['default_mode'])[0];rf=[f for f in fixes if at<f+4 and at+old.size>f];mapped=[]
     for f in rf:mapped.append(dict(rva=f,preserved_same_offset_width=f==at+old.disp_offset==at+new.imm_offset and old.disp_size==new.imm_size==4))
     kind='native-register-copy' if new.operands[1].type==X86_OP_REG else 'immediate-C7' if bytes(new.bytes).lstrip(b'\x66')[:1]==b'\xc7' else 'immediate-B8'
     reasons=[]
     if not actual:reasons.append('code identity not established; possible inline data/table')
     if refs[at]:reasons.append('unresolved interior pointer/transfer/literal references')
     if mapped and not all(x['preserved_same_offset_width'] for x in mapped):reasons.append('relocation field would move/change')
     if at//4096!=(at+old.size-1)//4096:reasons.append('instruction fetch page boundary')
     if kind=='immediate-C7':reasons.append('measured C7 replacement slower on Am386 and no demonstrated native486 benefit')
     elif kind=='native-register-copy':reasons.append('register-copy prototypes show no significant positive per-CPU gain')
     else:reasons.append('requires exact-encoding per-CPU timing and all indirect-entry proof; not promoted')
     row=dict(path=r['path'],sha256=sha,rva=at,file_offset=r['file_offset'],original=r['bytes'],replacement=q['bytes'],original_asm=r['asm'],new_asm=q['asm'],code_identity=actual,relocations=mapped,interior_references=refs[at],unresolved_module_indirect_jumps=len(unknown),kind=kind,approved=False,reasons=reasons,bytes_recovered=0,installed=False);rows.append(row);counts['alternatives']+=1
  else:
   for r in candidates:
    counts['legacy_candidate_sites']+=1;rows.append(dict(path=r['path'],location=r['location'],original=r['bytes'],alternatives=r['alternatives'],code_identity=False,approved=False,reason='NE/LE/DOS runtime mode, code/reference/loader CPU selection not certified; retain original',installed=False))
  (reports/(sha+'.json')).write_text(json.dumps(dict(path=inventory['path'],sha256=sha,sites=rows,approved=0),indent=2)+'\n');allrows.extend(rows)
  if n%100==0:print('Code/relocation census',n,len(paths),dict(counts),flush=True)
 (reports/'summary.json').write_text(json.dumps(dict(counts=dict(counts),approved=0,installed=0,scope='Recursive direct entry/export CFG, same instruction bytes, direct/HIGHLOW/raw interior references, original relocation field versus MOV immediate. Unresolved references are not dismissed as literals. No all-indirect proof or positive timing is inferred.'),indent=2)+'\n');print('Admission census complete',dict(counts),flush=True)
if __name__=='__main__':main()
