"""Full-medium sequence census; bounded, diversified symbolic synthesis queue."""
from lea_sequences_v29 import *
from inventory_lea_mov_v28 import ranges
import ctypes
OPS={'lea','mov','movzx','movsx','add','sub','inc','dec','shl','sal','imul','neg','and','or','xor','not','test','cmp'}
def main():
 DEST.mkdir(exist_ok=True);idx=json.loads((ROOT/'prefix-v26/inventory-index.json').read_text());cache=DEST/'binary-cache';cache.mkdir(exist_ok=True);cd=iso.pycdlib.PyCdlib();cd.open(str(SOURCE));decomp=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;decomp.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];decomp.restype=ctypes.c_uint
 def rank(x):
  name=x['path'].rsplit('/',1)[-1].lower()
  for n,token in enumerate(['win32k','gdi32','vga.d','vga.dr','videoprt','ntdll','msvcrt','user32']):
   if token in name:return n
  return 10
 seen=set();unique=set();counts=collections.Counter();families=collections.Counter();queue=[];perfamily=collections.Counter();errors=[];files=0
 for x in sorted(idx,key=lambda q:(rank(q),q['path'])):
  if x['sha256'] in seen or x.get('format')=='PE-non-x86':continue
  seen.add(x['sha256'])
  try:
   src=next((p for p in [ROOT/'prefix-v26/binary-cache'/(x['sha256']+'.bin'),ROOT/'lea-mov-v28/binary-cache'/(x['sha256']+'.bin'),cache/(x['sha256']+'.bin')] if p.exists()),None)
   if src:data=src.read_bytes()
   else:
    data=iso.extract(cd,x['path'])
    if data[:4] in [b'MSCF',b'SZDD',b'KWAJ']:
     cab=DEST/'scratch.cab';out=DEST/'scratch.bin';cab.write_bytes(data);assert decomp(str(cab),str(out),None)==0;data=out.read_bytes()
    (cache/(x['sha256']+'.bin')).write_bytes(data)
   assert core.sha(data)==x['sha256'];fmt,rr=ranges(data,x)
   for base,blob,mode,meta in rr:
    md=Cs(CS_ARCH_X86,CS_MODE_32 if mode==32 else CS_MODE_16);md.skipdata=True;recent=[]
    for pc,size,mn,operands in md.disasm_lite(blob,base):
     if mn not in OPS:recent=[];continue
     raw=blob[pc-base:pc-base+size];recent=(recent+[(pc,mn,operands,raw)])[-4:]
     for length in [2,3,4]:
      if len(recent)<length:continue
      window=recent[-length:]
      if not any(q[1]=='lea' for q in window):continue
      counts[f'windows_{length}']+=1;family='+'.join(q[1] for q in window);families[family]+=1
      if any('[' in q[2] and q[1]!='lea' for q in window):counts['memory_windows_not_fused']+=1;continue
      if not all(q[1] in OPS for q in window):continue
      assigned={FAMILIES.get(q[2].split(',')[0].strip(),(None,))[0] for q in window if q[1] not in ['test','cmp']}
      if None in assigned or len(assigned)!=1:counts['multiple_observable_register_outputs']+=1;continue
      counts['pure_one_output_windows']+=1;key=(mode,b''.join(q[3] for q in window))
      if key in unique:continue
      unique.add(key)
      # Every family is counted over the whole medium; the synthesis budget
      # is explicit and cannot silently become an approval for unsolved windows.
      if len(queue)>=160 or perfamily[family]>=3:continue
      perfamily[family]+=1;queue.append(dict(path=x['path'],sha256=x['sha256'],format=fmt,default_mode=mode,range_meta=meta,location=window[0][0],family=family,old=key[1].hex(),asm=[q[1]+' '+q[2] for q in window],code_identity_proved=False))
   files+=1
  except Exception as e:errors.append(dict(path=x['path'],error=repr(e)))
  if files%100==0:print('Sequence census',files,dict(counts),'queue',len(queue),'errors',len(errors),flush=True)
 cd.close();(DEST/'inventory-summary.json').write_text(json.dumps(dict(files=files,counts=dict(counts),families=dict(families),unique_pure_windows=len(unique),synthesis_queue=len(queue),errors=errors,complete=True,installed=0,limits='Entire medium raw ranges, not code proof. Straight-line supported windows of 2/3/4 instructions. 160 distinct-window synthesis budget, at most 3 per mnemonic family; every unprocessed window remains unapproved. No two-register result is discarded as dead.'),indent=2)+'\n');(DEST/'queue.json').write_text(json.dumps(queue,indent=2)+'\n');print('Full sequence census complete',files,len(queue),flush=True)
 results=[]
 for n,r in enumerate(queue):
  try:r['alternatives']=synthesize(bytes.fromhex(r['old']),r['default_mode'])
  except (ValueError,z.Z3Exception,AssertionError) as e:r['alternatives']=[];r['model_error']=str(e)
  results.append(r)
  if n%20==0:print('Sequence synthesis',n,len(queue),flush=True)
 (DEST/'candidates.json').write_text(json.dumps(dict(windows=results,installed=0,release_gate='Raw code identity, references, relocations, fault/debug contexts and positive per-CPU timing must all pass. Final-only fusions are categorically unapproved under the strict profile.'),indent=2)+'\n');print('Sequence synthesis complete',len(results),flush=True)
if __name__=='__main__':main()
