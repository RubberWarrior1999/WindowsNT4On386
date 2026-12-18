import sys, json, hashlib, io
from pathlib import Path
sys.path.insert(0, r'C:\Users\user\Downloads\xp486-cpuid\tools\python')
import pycdlib, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

root=Path(__file__).resolve().parent
original=root/'original';original.mkdir(exist_ok=True)
reports=root/'reports';reports.mkdir(exist_ok=True)
iso=root.parent/'Windows NT 4.0 sp6ai386.iso'
c=pycdlib.PyCdlib();c.open(str(iso))
manifest={'iso':str(iso),'size':iso.stat().st_size,'sha256':hashlib.file_digest(iso.open('rb'),'sha256').hexdigest(),'bootable':bool(c.eltorito_boot_catalog),'joliet':c.has_joliet(),'files':[]}
for path,dirs,files in c.walk(joliet_path='/i386'):
 for name in files:
  src=path+'/'+name;dst=original/src.removeprefix('/i386/');dst.parent.mkdir(parents=True,exist_ok=True)
  c.get_file_from_iso(local_path=str(dst),joliet_path=src)
  manifest['files'].append({'path':src,'size':dst.stat().st_size})
for src in ['/ntsp.ini','/cdlaunch/ntsp6.htm','/cdlaunch/readme.htm']:
 dst=original/Path(src).name;c.get_file_from_iso(local_path=str(dst),joliet_path=src)
c.close()
(reports/'iso-manifest.json').write_text(json.dumps(manifest,indent=2))
md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
targets={'cmpxchg','cmpxchg8b','xadd','bswap','invlpg','invd','wbinvd','cpuid','rdmsr','wrmsr','rdtsc','sysenter','sysexit','ud2','movaps','fxsave','fxrstor'}
core={'ntoskrnl.exe','ntkrnlmp.exe','ntdll.dll','hal.dll','hal486c.dll','kernel32.dll','win32k.sys','setupdd.sys','ntldr','update.exe','rpcrt4.dll','tcpip.sys','ntfs.sys','fastfat.sys','atapi.sys','scsiport.sys'}
inventory=[]
for p in sorted(original.rglob('*')):
 if not p.is_file():continue
 d=p.read_bytes();offs=[0]
 if p.name=='ntldr':offs=[i for i in range(len(d)-2) if d[i:i+2]==b'MZ']
 for off in offs:
  try:pe=pefile.PE(data=d[off:],fast_load=False)
  except pefile.PEFormatError:continue
  if pe.FILE_HEADER.Machine!=0x14c:continue
  item={'file':str(p.relative_to(original)),'pe_offset':off,'sha256':hashlib.sha256(d).hexdigest(),'base':hex(pe.OPTIONAL_HEADER.ImageBase),'entry_rva':hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),'hits':{}}
  if hasattr(pe,'VS_FIXEDFILEINFO'):
   v=pe.VS_FIXEDFILEINFO[0];item['version']='.'.join(str(x) for x in [v.FileVersionMS>>16,v.FileVersionMS&65535,v.FileVersionLS>>16,v.FileVersionLS&65535])
  exports=sorted([(e.address,(e.name or b'').decode(errors='replace')) for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if e.name and not e.forwarder])
  item['exports']={name:hex(a) for a,name in exports if any(s in name.lower() for s in ['interlocked','flush','processor','tb','invalid','trap'])}
  listing=[]
  for sec in pe.sections:
   if not sec.Characteristics&0x20000000:continue
   for a,size,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
    op=m.removeprefix('lock ')
    if op in targets or op.startswith('cmov'):
     near=next(((ea,en) for ea,en in reversed(exports) if ea<=a),None)
     hit={'rva':hex(a),'file_offset':hex(off+pe.get_offset_from_rva(a)),'instruction':m+' '+o}
     if near:hit['preceding_export']=near[1];hit['distance_from_export']=a-near[0]
     item['hits'].setdefault(op,[]).append(hit)
    if p.name in core:listing.append(f'{a:08x} {m:14} {o}')
  if listing:(reports/(p.name+('.'+str(off) if off else '')+'.asm.txt')).write_text('\n'.join(listing),encoding='utf-8')
  inventory.append(item)
  if p.name in core:print(item['file'],item.get('version',''),hex(off),{k:len(v) for k,v in item['hits'].items()},flush=True)
  pe.close()
(reports/'instruction-inventory.json').write_text(json.dumps(inventory,indent=2),encoding='utf-8')
summary={}
for x in inventory:
 for op,hits in x['hits'].items():summary[op]=summary.get(op,0)+len(hits)
print('PE images',len(inventory),'linear-disassembly candidates',summary,flush=True)
