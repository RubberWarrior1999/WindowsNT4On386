"""Supplement prefix inventory with LE/LX object modes and implicit 67 classes.

Uses the public Open Watcom LE/LX structure specification. Object mode is
recorded, never confused with proof of actual real/protected/v86 execution.
"""
from inventory_prefix_v26 import *
from address_prefix_v26 import IMPLICIT
DEST=ROOT/'prefix-v26';LEG=DEST/'legacy-objects';ADR=DEST/'address67'

def flat(data):
 n=int.from_bytes(data[0x3c:0x40],'little');kind=data[n:n+2].decode();u=lambda off:struct.unpack_from('<I',data,n+off)[0]
 assert data[n+2:n+4]==b'\0\0','Unsupported LE byte/word order'
 pages,startobj,eip,pagesize,last=u(0x14),u(0x18),u(0x1c),u(0x28),u(0x2c)
 ot,count,pm,dp=u(0x40),u(0x44),u(0x48),u(0x80);assert 0<pagesize<=65536 and count<10000
 objects=[];rows=[];counts=collections.Counter();unsupported=[]
 for oi in range(count):
  size,base,flags,index,maps,res=struct.unpack_from('<6I',data,n+ot+24*oi);obj=dict(number=oi+1,size=size,preferred_base=base,flags=flags,executable=bool(flags&4),default_bits=32 if flags&0x2000 else 16,page_map_index=index,page_map_entries=maps,pages=[])
  objects.append(obj)
  if not flags&4:continue
  assert maps<=pages and maps*pagesize>=size or size==0,(oi,maps,pagesize,size)
  chunks=[];piece=bytearray();piece_start=0
  for k in range(maps):
   at=n+pm+(index-1+k)*(4 if kind=='LE' else 8)
   if kind=='LE':
    number=int.from_bytes(data[at:at+3],'big');pf=data[at+3];off=dp+(number-1)*pagesize;length=last if number==pages and last else pagesize
   else:
    po,length,pf=struct.unpack_from('<IHH',data,at);assert last<32;off=dp+(po<<last)
   obj['pages'].append(dict(logical=k,flags=pf,file_offset=off,stored_bytes=length))
   remain=max(0,min(pagesize,size-k*pagesize))
   if pf==0:
    assert 0<=off<=len(data) and off+length<=len(data),(oi,k,off,length,len(data));part=data[off:off+min(length,remain)]+bytes(max(0,remain-length))
   elif pf==3:part=bytes(remain)
   else:
    unsupported.append(dict(object=oi+1,page=k,flags=pf,reason='Iterated/invalid/range page not expanded; not decoded or patched'))
    if piece:chunks.append((piece_start,bytes(piece)));piece=bytearray()
    piece_start=(k+1)*pagesize;continue
   if not piece:piece_start=k*pagesize
   piece.extend(part)
  if piece:chunks.append((piece_start,bytes(piece)))
  for chunkbase,raw in chunks:
   md=Cs(CS_ARCH_X86,CS_MODE_32 if obj['default_bits']==32 else CS_MODE_16);md.skipdata=True
   for at,sz,mn,ops in md.disasm_lite(raw,chunkbase):
    if mn=='.byte':continue
    body=raw[at-chunkbase:at-chunkbase+sz];k=0
    while k<len(body) and body[k] in PREFIX:k+=1
    pre=body[:k]
    if 0x66 not in pre and 0x67 not in pre:continue
    counts['instructions_with_size_prefix']+=1;counts['operand_66_instances']+=pre.count(0x66);counts['address_67_instances']+=pre.count(0x67)
    rows.append(dict(object=oi+1,object_offset=at,preferred_VA=base+at,default_bits=obj['default_bits'],effective_address_bits=48-obj['default_bits'] if 0x67 in pre else obj['default_bits'],operand_66=0x66 in pre,address_67=0x67 in pre,bytes=body.hex(),mnemonic=mn,operands=ops,implicit_address=mn.split()[-1] in IMPLICIT,execution_mode='Unknown; object BIG flag establishes default width only',code_identity_proved=False))
 return dict(format=kind,objects=objects,prefixes=rows,counts=dict(counts),unexpanded_pages=unsupported,entry_object=startobj,entry_offset=eip,installed=False,limits='Reconstructed logical pages decoded including cross-page instructions. No NE/LE loader/relocation integration. Invalid/iterated/range pages fail closed. CS modes may switch at runtime; real/protected/v86 execution is not inferred from file format.')

def main():
 LEG.mkdir(exist_ok=True);ADR.mkdir(exist_ok=True);index=json.loads((DEST/'inventory-index.json').read_text());flatrows=[x for x in index if 'requires-object-mode' in x.get('format','')];cd=iso.pycdlib.PyCdlib();cd.open(str(SOURCE));decomp=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;decomp.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];decomp.restype=ctypes.c_uint;added=collections.Counter();allflat=[]
 for x in flatrows:
  data=iso.extract(cd,x['path'])
  if data[:4] in [b'MSCF',b'SZDD',b'KWAJ']:
   cab=LEG/'scratch.cab';out=LEG/'scratch.bin';cab.write_bytes(data);assert decomp(str(cab),str(out),None)==0;data=out.read_bytes()
  assert core.sha(data)==x['sha256'];r=flat(data);r.update(path=x['path'],sha256=x['sha256']);(LEG/(x['sha256']+'.json')).write_text(json.dumps(r,indent=2)+'\n');(DEST/'binary-cache'/(x['sha256']+'.bin')).write_bytes(data);added.update(r['counts']);allflat.append(dict(path=x['path'],sha256=x['sha256'],format=r['format'],counts=r['counts'],unexpanded_pages=len(r['unexpanded_pages'])));print(x['path'],r['counts'],len(r['unexpanded_pages']),flush=True)
 cd.close();(LEG/'summary.json').write_text(json.dumps(dict(modules=allflat,additional_counts=dict(added),structure_reference='https://raw.githubusercontent.com/open-watcom/open-watcom-v2/master/bld/watcom/h/exeflat.h',installed=0),indent=2)+'\n')
 allrows=[];classes=collections.Counter();modes=collections.Counter();formats=collections.Counter()
 for x in index:
  if x.get('duplicate_of') or not x.get('report'):continue
  r=json.loads(Path(x['report']).read_text())
  for q in r['instructions']:
   if not q['address_67']:continue
   category='implicit-'+q['mnemonic'].split()[-1] if q['mnemonic'].split()[-1] in IMPLICIT else 'explicit-memory-or-LEA' if '[' in q['operands'] else 'no-explicit-EA; implicit-review-required'
   classes[category]+=1;modes[str(q['default_address_bits'])]+=1;formats[r['format']]+=1
   allrows.append(dict(path=x['path'],sha256=x['sha256'],format=r['format'],file_offset=q['file_offset'],rva_or_segment_offset=q['rva_or_segment_offset'],default_bits=q['default_address_bits'],effective_bits=q['effective_address_bits'],bytes=q['bytes'],asm=q['mnemonic']+' '+q['operands'],classification=category,execution_mode='unresolved real/protected/v86',installed=False))
 for x in allflat:
  r=json.loads((LEG/(x['sha256']+'.json')).read_text())
  for q in r['prefixes']:
   if not q['address_67']:continue
   category='implicit-'+q['mnemonic'].split()[-1] if q['implicit_address'] else 'explicit-memory-or-LEA' if '[' in q['operands'] else 'no-explicit-EA; implicit-review-required';classes[category]+=1;modes[str(q['default_bits'])]+=1;formats[r['format']]+=1;allrows.append(dict(path=x['path'],sha256=x['sha256'],format=r['format'],**q,classification=category,installed=False))
 (ADR/'inventory.json').write_text(json.dumps(dict(total_instructions=len(allrows),categories=dict(classes),default_bits=dict(modes),formats=dict(formats),instructions=allrows,installed=0,raw_code_identity_not_proved=True),indent=2)+'\n');print('67 inventory',len(allrows),dict(classes),flush=True)

if __name__=='__main__':main()
