"""Entire NT4 medium: all LEA, not only size-prefixed byte matches."""
from lea_mov_v28 import *
from inventory_prefix_v26 import code_ranges
import ctypes,os

def ranges(data,entry):
 fmt,rr=code_ranges(data)
 if fmt.startswith(('LE-','LX-')):
  header=int.from_bytes(data[0x3c:0x40],'little');page_size=int.from_bytes(data[header+0x28:header+0x2c],'little');assert 0<page_size<=65536
  meta=json.loads((ROOT/'prefix-v26/legacy-objects'/(entry['sha256']+'.json')).read_text());result=[]
  for obj in meta['objects']:
   if not obj['executable']:continue
   blob=bytearray();start=0
   for page in obj['pages']:
    remaining=max(0,min(page_size,obj['size']-page['logical']*page_size))
    if page['flags']==0:
     n=min(page['stored_bytes'],remaining);part=data[page['file_offset']:page['file_offset']+n]+bytes(remaining-n)
    elif page['flags']==3:part=bytes(remaining)
    else:
     if blob:result.append((start,bytes(blob),obj['default_bits'],dict(object=obj['number'],object_offset=start)))
     blob=bytearray();start=(page['logical']+1)*page_size;continue
    if not blob:start=page['logical']*page_size
    blob.extend(part)
   if blob:result.append((start,bytes(blob),obj['default_bits'],dict(object=obj['number'],object_offset=start)))
  return meta['format'],result
 return fmt,[(base,data[off:off+size],mode,dict(file_offset=off,label=label,flags=flags)) for base,off,size,mode,label,flags in rr]

def main():
 DEST.mkdir(exist_ok=True);reports=DEST/'inventory';reports.mkdir(exist_ok=True);cache=DEST/'binary-cache';cache.mkdir(exist_ok=True);index=json.loads((ROOT/'prefix-v26/inventory-index.json').read_text());cd=iso.pycdlib.PyCdlib();assert iso.digest(SOURCE)==SOURCE_SHA;cd.open(str(SOURCE));decomp=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;decomp.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];decomp.restype=ctypes.c_uint;seen=set();out=[];total=collections.Counter();errors=[]
 for n,x in enumerate(index):
  if x['sha256'] in seen:continue
  seen.add(x['sha256'])
  if x.get('format')=='PE-non-x86':continue
  target=reports/(x['sha256']+'.json')
  try:
   if target.exists():r=json.loads(target.read_text())
   else:
    src=ROOT/'prefix-v26/binary-cache'/(x['sha256']+'.bin')
    if src.exists():data=src.read_bytes()
    else:
     data=iso.extract(cd,x['path'])
     if data[:4] in [b'MSCF',b'SZDD',b'KWAJ']:
      cab=DEST/'scratch.cab';tmp=DEST/'scratch.bin';cab.write_bytes(data);assert decomp(str(cab),str(tmp),None)==0;data=tmp.read_bytes()
     (cache/(x['sha256']+'.bin')).write_bytes(data)
    assert core.sha(data)==x['sha256'];fmt,rr=ranges(data,x);rows=[];counts=collections.Counter()
    for ri,(base,blob,mode,meta) in enumerate(rr):
     md=Cs(CS_ARCH_X86,CS_MODE_32 if mode==32 else CS_MODE_16);md.skipdata=True
     for pc,sz,mn,ops in md.disasm_lite(blob,base):
      if mn!='lea':continue
      raw=blob[pc-base:pc-base+sz];i=instructions(raw,mode)[0];mem=i.operands[1].mem;family='absolute' if not mem.base and not mem.index else 'single-source-zero-disp' if mem.disp==0 and (bool(mem.base)^bool(mem.index)) and (not mem.index or mem.scale==1) else 'affine';counts['LEA']+=1;counts[family]+=1
      alts=prove_options(raw,mode,include_shorter=True);qualified=[q for q in alts if q['proof']['proved']];counts['strict_equivalent_alternatives']+=len(qualified);counts['strict_equivalent_sites']+=bool(qualified);counts['shorter_value_only_alternatives']+=sum(q['value_only_equivalent'] and not q['same_size'] for q in alts)
      rows.append(dict(path=x['path'],sha256=x['sha256'],range=ri,location=pc,location_meta=meta,file_offset=meta['file_offset']+pc-base if 'file_offset' in meta else None,default_mode=mode,destination_bits=i.operands[0].size*8,address_bits=i.addr_size*8,bytes=raw.hex(),asm=text(i),family=family,source_registers=[i.reg_name(q) for q in [mem.base,mem.index] if q],scale=mem.scale,disp=mem.disp,alternatives=alts,code_identity_proved=False,installed=False))
    r=dict(path=x['path'],sha256=x['sha256'],format=fmt,counts=dict(counts),sites=rows,installed=False);target.write_text(json.dumps(r,indent=2)+'\n')
   out.append(dict(path=x['path'],sha256=x['sha256'],format=r['format'],report=str(target),counts=r['counts']));total.update(r['counts'])
  except Exception as e:errors.append(dict(path=x['path'],error=repr(e)))
  if n%100==0:
   print(n,len(index),dict(total),'errors',len(errors),flush=True);(DEST/'inventory-progress.json').write_text(json.dumps(dict(processed=n,total=len(index),counts=dict(total),errors=errors),indent=2))
 cd.close();(DEST/'inventory-index.json').write_text(json.dumps(out,indent=2)+'\n');(DEST/'inventory-summary.json').write_text(json.dumps(dict(source=str(SOURCE),source_sha256=SOURCE_SHA,unique_x86_legacy_files=len(out),counts=dict(total),errors=errors,complete=True,installed=0,limits='Raw executable-range decoding. Embedded tables, modeswitch thunks, NE mode ambiguity and DOS code/data mixtures remain unapproved. LE/LX pages use prior verified maps (4096-byte pages on this medium). All matches require separate code/reference/relocation/timing gates.'),indent=2)+'\n');print('Completed LEA/MOV inventory',dict(total),flush=True)
if __name__=='__main__':main()
