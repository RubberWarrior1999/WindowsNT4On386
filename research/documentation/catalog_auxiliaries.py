"""Explicit CAS auxiliary assembly and v22 numeric call-site lists."""
from pathlib import Path
import json,csv,hashlib,sys
ROOT=Path(__file__).resolve().parent.parent;OUT=ROOT/'documentation/complete-2026-12-03'
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 rows=[]
 for folder in ['kernel-386-v20','cas-fast-v20']:
  file=ROOT/folder/'cas.json';m=json.loads(file.read_text())
  for part,filename in [('kernel','ntoskrnl.exe'),('user','user/kernel32.dll')]:
   if not isinstance(m.get(part),dict) or not (ROOT/folder/filename).exists():continue
   data=m[part];binary=ROOT/folder/filename;p=pefile.PE(str(binary),fast_load=True)
   for key,rva in data.items():
    if not key.endswith('_rva') or not isinstance(rva,int):continue
    prefix=key[:-4];asm=data.get(prefix+'_asm');size=data.get(prefix+'_size');code=p.get_data(rva,size).hex() if asm and isinstance(size,int) else None
    rows.append(dict(stage=folder,module=Path(filename).name,field=key,rva=f'0x{rva:X}',preferred_va=f'0x{p.OPTIONAL_HEADER.ImageBase+rva:X}',file_offset=f'0x{p.get_offset_from_rva(rva):X}',size=size if asm else None,complete_generated_bytes=code,assembly=asm,evidence=str(file.relative_to(ROOT)),output_sha256=sha(binary)))
 with (OUT/'cas-auxiliaries.csv').open('w',newline='',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 (OUT/'cas-auxiliaries.json').write_text(json.dumps(rows,indent=2)+'\n')
 sites=[]
 for variant in ['up','mp']:
  file=ROOT/'cas-folds-v22'/f'win32k-{variant}.json';m=json.loads(file.read_text());src=Path(m['source']);out=Path(m['output']);assert sha(src)==m['source_sha256'] and sha(out)==m['output_sha256'];a=pefile.PE(str(src),fast_load=True);b=pefile.PE(str(out),fast_load=True)
  for rva in m['call_sites']:sites.append(dict(variant=variant,module='win32k.sys',rva=f'0x{rva:X}',source_file_offset=f'0x{a.get_offset_from_rva(rva):X}',output_file_offset=f'0x{b.get_offset_from_rva(rva):X}',original=a.get_data(rva,6).hex(),replacement=b.get_data(rva,6).hex(),stub_rva=f"0x{m['stub_rva']:X}",evidence=str(file.relative_to(ROOT)),source_sha256=m['source_sha256'],output_sha256=m['output_sha256']))
 with (OUT/'v22-win32k-call-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,fieldnames=list(sites[0]));w.writeheader();w.writerows(sites)
 (OUT/'v22-win32k-call-sites.json').write_text(json.dumps(sites,indent=2)+'\n');print('Explicit CAS code locations',len(rows),'guarded WIN32K call sites',len(sites),flush=True)
if __name__=='__main__':main()
