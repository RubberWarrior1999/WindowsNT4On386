"""Consolidate recorded evidence. Preserve old manuals and distinguish statuses."""
from pathlib import Path
import csv,json,hashlib,re,sys,collections,shutil
ROOT=Path(__file__).resolve().parent.parent;DOC=ROOT/'documentation';OUT=DOC/'complete-2026-12-03'
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
def dump(p,x):p.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def hexbytes(x):
 if not isinstance(x,str):return None
 s=re.sub(r'\s','',x)
 return s.lower() if s and len(s)%2==0 and re.fullmatch('[0-9a-fA-F]+',s) else None
def number(x):
 try:return int(x,0) if isinstance(x,str) else x if isinstance(x,int) and not isinstance(x,bool) else None
 except ValueError:return None
def csvwrite(path,rows):
 if not rows:return
 with path.open('w',newline='',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def main():
 OUT.mkdir(exist_ok=True);folders=sorted(ROOT.glob('kernel-386-v*'))+[ROOT/'cas-fast-v20',ROOT/'cas-folds-v22',ROOT/'optimization-v24',ROOT/'boolean-v25',ROOT/'maxperf-v30/revision2']
 metadata=[];binaries={};paths={};errors=[];json_paths=[]
 for folder in folders:
  if not folder.is_dir():continue
  # Only saved payload/source subtrees, not RAM captures or media inventories.
  dirs=[folder]+[folder/s for s in ['source','user-source','user','full','no-growth-graphics-r2','profile386/full','profile486/full'] if (folder/s).is_dir()]
  for directory in dirs:
   for p in directory.iterdir():
    if p.is_file() and p.suffix.lower() in ['.exe','.dll','.sys']:
     digest=sha(p);binaries.setdefault(digest,p);paths[str(p)]=digest
    elif p.is_file() and p.suffix=='.json':
     json_paths.append(p)
     match=re.match(r'(.+\.(?:exe|dll|sys))\.',p.name,re.I)
     if match and (directory/match[1]).is_file():metadata.append((p,directory/match[1],''))
 registered={(p,pointer) for p,_,pointer in metadata}
 for p in sorted(set(json_paths)):
  if (p,'') in registered:continue
  m=json.loads(p.read_text())
  if not isinstance(m,dict):continue
  if isinstance(m.get('output_sha256'),str) and m['output_sha256'] in binaries:
   metadata.append((p,binaries[m['output_sha256']],''));registered.add((p,''))
  elif p.name=='cas.json':
   for key,candidates in [('kernel',[p.parent/'ntoskrnl.exe']),('user',[p.parent/'user/kernel32.dll',p.parent/'kernel32.dll'])]:
    binary=next((b for b in candidates if b.exists()),None)
    if binary and isinstance(m.get(key),dict):metadata.append((p,binary,'/'+key))
 cache={}
 def pe(path):
  if not path:return None
  key=str(path)
  if key not in cache:
   try:cache[key]=pefile.PE(str(path),fast_load=True)
   except pefile.PEFormatError:cache[key]=None
  return cache[key]
 records=[];locations=[];sources=[]
 for mpath,binary,pointerroot in sorted(set(metadata)):
  m=json.loads(mpath.read_text())
  if pointerroot:m=m[pointerroot[1:]]
  module=m.get('module',m.get('name',binary.name));module=module if isinstance(module,str) else binary.name
  outputsha=paths[str(binary)];sourcehash=m.get('source_sha256');originalhash=m.get('original_v22_sha256',sourcehash);source=binaries.get(originalhash);srcpe=pe(source);outpe=pe(binary);rel=str(mpath.relative_to(ROOT));stage=rel.split('/')[0] if '/' in rel else rel.split('\\')[0]
  status='historical/generated payload'
  if rel.startswith('kernel-386-v20'):status='v20 installed reference payload'
  elif rel.startswith('boolean-v25'):status='strict v25 ISO payload'
  elif rel.startswith('maxperf-v30'):status='maxperf R2 experimental clone payload; no ISO promotion'
  elif rel.startswith('optimization-v24'):status='strict optimization payload variant; see path'
  sources.append(dict(manifest=rel,sha256=sha(mpath),binary=str(binary.relative_to(ROOT)),binary_sha256=outputsha,manifest_output_sha256=m.get('output_sha256'),manifest_matches_binary=outputsha==m.get('output_sha256') if m.get('output_sha256') else None,source_sha256=sourcehash,status=status))
  def walk(value,pointer=''):
   if isinstance(value,list):
    for n,v in enumerate(value):walk(v,pointer+'/'+str(n))
   elif isinstance(value,dict):
    at=next((number(value[k]) for k in ['rva','original_rva','start','context_rva'] if k in value and number(value[k]) is not None),None)
    old=next((hexbytes(value[k]) for k in ['old_bytes','original_bytes','original','bytes'] if k in value and hexbytes(value[k])),None)
    new=next((hexbytes(value[k]) for k in ['new_bytes','replacement_bytes','replacement','new','actual_bytes'] if k in value and hexbytes(value[k])),None)
    asm=next((value[k] for k in ['old_asm','original_asm','instruction','asm','operation','op','kind'] if isinstance(value.get(k),str)),None)
    iswindow=pointer.split('/')[-2:-1]==['windows']
    if at is not None and (old or new or asm):
     fileoff=None;srcoff=None;source_verified=False;actual=None
     if srcpe and old:
      try:
       source_verified=srcpe.get_data(at,len(bytes.fromhex(old))).hex()==old
       if source_verified:srcoff=srcpe.get_offset_from_rva(at)
      except (pefile.PEFormatError,OverflowError):pass
     if outpe:
      try:
       fileoff=outpe.get_offset_from_rva(at)
       if old and 0<=at<outpe.OPTIONAL_HEADER.SizeOfImage:actual=outpe.get_data(at,len(bytes.fromhex(old))).hex()
      except (pefile.PEFormatError,OverflowError):pass
     category='recorded source instruction / coverage, not necessarily a physical replacement'
     if new:category='explicit replacement or runtime patch record'
     if iswindow:category='detour window; emitted bytes read from versioned output image';new=actual
     base=outpe.OPTIONAL_HEADER.ImageBase if outpe else number(m.get('base'))
     record=dict(stage=stage,module=module,status=status,category=category,rva=f'0x{at:X}',preferred_va=f'0x{base+at:X}' if base is not None else None,
      source_file_offset=f'0x{srcoff:X}' if srcoff is not None else None,output_file_offset=f'0x{fileoff:X}' if fileoff is not None else None,
      original=old,replacement=new,output_bytes_same_span=actual,assembly=asm,
      trampoline_rva=value.get('trampoline_rva',value.get('stub_rva')),native_rva=value.get('native_rva'),
      original_bytes_verified=source_verified,source_sha256=originalhash,output_sha256=outputsha,
      evidence=rel,json_pointer=pointer)
     records.append(record)
    for k,v in value.items():
     n=number(v)
     if n is not None and (k.endswith('_rva') or k in ['gate','hook','fallback','ret','fallthrough'] or pointer.endswith('/helpers')):
      locations.append(dict(stage=stage,module=module,field=k,value=f'0x{n:X}',evidence=rel,json_pointer=pointer+'/'+k,status=status))
     if isinstance(v,(dict,list)):walk(v,pointer+'/'+k)
  try:walk(m,pointerroot)
  except Exception as e:errors.append(dict(manifest=rel,error=repr(e)))
 legacy=json.loads((DOC/'catalog/instruction-sites.json').read_text());dump(OUT/'sites.json',dict(records=records,legacy_409_sites=legacy,source_manifests=sources,errors=errors,
  conventions='RVA is not raw file offset. VA is preferred base+RVA, not necessarily loaded VA. A coverage record is not an applied patch. Runtime rows may remain original on disk. Source offsets are reported only if original bytes match a hash-identified source PE. output_bytes_same_span is an observation, not necessarily the runtime replacement.'))
 csvwrite(OUT/'sites.csv',records);csvwrite(OUT/'code-locations.csv',locations);dump(OUT/'source-manifests.json',sources)
 # Preserve all generating scripts at this documentation revision.
 scripts=OUT/'sources';scripts.mkdir(exist_ok=True)
 scriptrows=[]
 for p in sorted(ROOT.glob('*.py')):
  target=scripts/p.name
  if not target.exists():shutil.copy2(p,target)
  scriptrows.append(dict(file=p.name,sha256=sha(target)))
 dump(scripts/'manifest.json',scriptrows)
 inventory=dict(manifests=len(sources),instruction_and_patch_records=len(records),code_locations=len(locations),legacy_instruction_forms=len(legacy),emitter_scripts=len(scriptrows),records_by_status=dict(collections.Counter(r['status'] for r in records)),errors=errors,unique_instruction_count_not_claimed=True)
 dump(OUT/'catalog-summary.json',inventory);print(json.dumps(inventory,indent=2),flush=True)
if __name__=='__main__':main()
