"""All-opcode, 3..16-window census; priority-first bounded SSA synthesis."""
from superopt_v31 import *
from inventory_lea_mov_v28 import ranges
import ctypes

def rank(name):
 for n,token in enumerate(['win32k','gdi32','vga.dr','vga.d','dibeng','videoprt','ntdll','msvcrt','user32']):
  if token in name.lower():return n
 return 10

def census():
 DEST.mkdir(exist_ok=True);idx=json.loads((ROOT/'prefix-v26/inventory-index.json').read_text());seen=set();counts=collections.Counter();families=collections.Counter();queue=[];keys=set();perlength=collections.Counter();permodule=collections.Counter();perfamily=collections.Counter();errors=[];files=0
 for x in sorted(idx,key=lambda x:(rank(x['path']),x['path'])):
  if x['sha256'] in seen or x.get('format')=='PE-non-x86':continue
  seen.add(x['sha256'])
  try:
   path=next(p for p in [ROOT/d/(x['sha256']+'.bin') for d in ['prefix-v26/binary-cache','lea-mov-v28/binary-cache','lea-sequence-v29/binary-cache']] if p.exists())
   data=path.read_bytes();assert core.sha(data)==x['sha256'];fmt,rr=ranges(data,x)
   local=collections.Counter()
   for base,blob,mode,meta in rr:
    md=Cs(CS_ARCH_X86,CS_MODE_32 if mode==32 else CS_MODE_16);md.skipdata=True;recent=[]
    for pc,size,mn,ops in md.disasm_lite(blob,base):
     if mn not in SUPPORTED:
      if 3<=len(recent)<=16:local['supported_runs_3_to_16']+=1
      recent=[];continue
     if mn!='lea' and '[' in ops:local['memory_instructions_fenced']+=1;recent=[];continue
     if ops.split(',')[0].strip() in ['esp','sp']:local['stack_mutation_fenced']+=1;recent=[];continue
     recent=(recent+[(pc,size,mn,ops)])[-16:]
     for length in range(3,len(recent)+1):
      local[f'windows_{length}']+=1
      # Six diversified representatives per length, max three per module.
      # Entire medium counts are not limited by this synthesis budget.
      if perlength[length]>=6 or permodule[x['sha256'],length]>=3:continue
      window=recent[-length:];family='+'.join(q[2] for q in window)
      if perfamily[family]>=BUDGET['family_windows']:continue
      start=window[0][0];raw=blob[start-base:pc-base+size];key=(mode,raw)
      if key in keys:continue
      keys.add(key);perlength[length]+=1;permodule[x['sha256'],length]+=1;perfamily[family]+=1
      queue.append(dict(path=x['path'],sha256=x['sha256'],format=fmt,default_mode=mode,range_meta=meta,location=start,
        family=family,old=raw.hex(),asm=[q[2]+' '+q[3] for q in window],length=length,
        has_LEA=any(q[2]=='lea' for q in window),has_product=any(q[2] in ['mul','imul'] for q in window),
        code_identity_proved=False,all_references_certified=False,frequency_profile='not measured',installed=False))
   counts.update(local);files+=1
  except Exception as e:errors.append(dict(path=x['path'],error=repr(e)))
  if files%100==0:print('Superopt census',files,'queue',len(queue),'errors',len(errors),flush=True)
 (DEST/'queue.json').write_text(json.dumps(queue,indent=2)+'\n')
 (DEST/'inventory.json').write_text(json.dumps(dict(files=files,counts=dict(counts),queue=len(queue),errors=errors,complete=True,
  default_modes=[16,32],windows=list(range(3,17)),requires_LEA=False,
  queue_budget='6 diversified distinct windows per length 3..16; at most 3 per module per length and 3 per mnemonic family. Graphic priority. Unsolved windows are not approved.',
  decoded_windows_are_not_confirmed_code=True,installed=0),indent=2)+'\n')
 print('Superopt census complete',files,len(queue),'errors',len(errors),flush=True)

def fixtures():
 examples={
  'triple-LEA':'lea eax,[eax+1];lea eax,[eax+2];lea eax,[eax+3]',
  'four-LEA':'lea eax,[eax+1];lea eax,[eax+2];lea eax,[eax+3];lea eax,[eax+4]',
  'five-product':'imul eax,eax,3;lea eax,[eax+2];lea eax,[eax+3];lea eax,[eax+5];test eax,eax',
  'six-no-LEA':'mov eax,ebx;add eax,eax;add eax,ebx;add eax,4;sub eax,1;test eax,eax',
  'eight-product':'imul eax,eax,3;lea eax,[eax+1];lea eax,[eax+2];lea eax,[eax+3];lea eax,[eax+4];lea eax,[eax+5];lea eax,[eax+6];test eax,eax',
  'nine-boolean':'and eax,255;and eax,127;and eax,63;and eax,31;and eax,15;and eax,7;and eax,3;and eax,1;test eax,eax',
  'sixteen-LEA':';'.join(['lea eax,[eax+1]']*15+['test eax,eax']),
  'MUL-high-output':'mov ebx,3;mul ebx;mov edx,0;test eax,eax',
  'SHLD-identity':'shld eax,eax,1;ror eax,1;test eax,eax',
  'boolean-cancellation':'xor eax,ebx;xor eax,ebx;test eax,eax',
  'beam-times27':'imul eax,eax,27;lea eax,[eax+1];test eax,eax',
 }
 rows=[]
 for name,asm in examples.items():
  raw=assemble(asm,32);r=dict(name=name,old=raw.hex(),asm=asm,default_mode=32,code_identity_proved='synthetic ROM fixture',installed=False)
  r.update(synthesize(raw));rows.append(r);print('Superopt fixture',name,len(r['alternatives']),flush=True)
  (DEST/'fixtures.json').write_text(json.dumps(rows,indent=2)+'\n')

def solve():
 rows=[];queue=json.loads((DEST/'queue.json').read_text())
 for n,r in enumerate(sorted(queue,key=lambda r:(r['length'],not r['has_product'],rank(r['path'])))):
  try:r.update(synthesize(bytes.fromhex(r['old']),r['default_mode']))
  except (ValueError,z.Z3Exception) as e:r['model_error']=str(e);r['alternatives']=[]
  rows.append(r);(DEST/'candidates.json').write_text(json.dumps(rows,indent=2)+'\n');print('Superopt SMT',n+1,len(queue),r['length'],len(r['alternatives']),flush=True)

if __name__=='__main__':
 DEST.mkdir(exist_ok=True)
 action=sys.argv[1] if len(sys.argv)>1 else 'census'
 {'census':census,'fixtures':fixtures,'solve':solve}[action]()
