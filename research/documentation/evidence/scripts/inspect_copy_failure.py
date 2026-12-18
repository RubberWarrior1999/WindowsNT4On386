"""Read-only FAT16 copy verification for the experimental NT4 VM."""
from pathlib import Path
import struct,sys,hashlib,json
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
f=(ROOT/'vm/original-386/disk.img').open('rb')
def read(at,n):
 f.seek(at);return f.read(n)
mbr=read(0,512);base=struct.unpack_from('<I',mbr,454)[0]*512
boot=read(base,512)
bps=struct.unpack_from('<H',boot,11)[0];spc=boot[13]
res=struct.unpack_from('<H',boot,14)[0];nf=boot[16]
entries=struct.unpack_from('<H',boot,17)[0];spf=struct.unpack_from('<H',boot,22)[0]
fat=read(base+res*bps,spf*bps)
rootat=base+(res+nf*spf)*bps;dataat=rootat+((entries*32+bps-1)//bps)*bps
def chain(c):
 out=bytearray();seen=set()
 while 2<=c<0xfff8:
  assert c not in seen and c*2+2<=len(fat),(c,seen)
  seen.add(c);out.extend(read(dataat+(c-2)*spc*bps,spc*bps))
  c=struct.unpack_from('<H',fat,c*2)[0]
 return bytes(out)
found=[]
def walk(data,path='',depth=0):
 assert depth<20
 for off in range(0,len(data),32):
  e=data[off:off+32]
  if e[0]==0:break
  if e[0]==0xe5 or e[11]==15 or e[11]&8:continue
  name=e[:8].decode('ascii',errors='replace').rstrip();ext=e[8:11].decode('ascii',errors='replace').rstrip()
  if name in ['.','..']:continue
  name+=('.'+ext if ext else '');full=path+'/'+name
  c=struct.unpack_from('<H',e,26)[0];size=struct.unpack_from('<I',e,28)[0]
  if e[11]&16:walk(chain(c),full,depth+1)
  elif 'OLEACC' in name:
   b=chain(c)[:size];out=ROOT/'reports/oleacc-copy'/('disk-'+name.lower());out.write_bytes(b)
   found.append({'guest_path':full,'size':size,'sha256':hashlib.sha256(b).hexdigest(),'saved':str(out)})
walk(read(rootat,entries*32))
result={'disk_files':found,'images':[]}
for p in (ROOT/'reports/oleacc-copy').iterdir():
 b=p.read_bytes();entry={'file':p.name,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
 try:
  pe=pefile.PE(data=b);entry.update(checksum=hex(pe.OPTIONAL_HEADER.CheckSum),computed_checksum=hex(pe.generate_checksum()),machine=hex(pe.FILE_HEADER.Machine),characteristics=hex(pe.FILE_HEADER.Characteristics),version=[hex(x.FileVersionMS)+':'+hex(x.FileVersionLS) for x in getattr(pe,'VS_FIXEDFILEINFO',[])])
 except pefile.PEFormatError as ex:entry['error']=str(ex)
 result['images'].append(entry)
(ROOT/'reports/oleacc-copy-result.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
