"""Read-only boot file inventory of the two FAT16 guest images."""
from pathlib import Path
import struct,hashlib,json
ROOT=Path(__file__).resolve().parent
class FAT16:
 def __init__(self,path):
  self.path=Path(path);self.f=self.path.open('rb');m=self.read(0,512)
  self.base=struct.unpack_from('<I',m,454)[0]*512;b=self.read(self.base,512)
  self.bps=struct.unpack_from('<H',b,11)[0];self.spc=b[13];self.res=struct.unpack_from('<H',b,14)[0]
  self.nf=b[16];self.entries=struct.unpack_from('<H',b,17)[0];self.spf=struct.unpack_from('<H',b,22)[0]
  assert self.bps==512 and self.spc and self.spf
  self.fat=self.read(self.base+self.res*self.bps,self.spf*self.bps)
  self.rootat=self.base+(self.res+self.nf*self.spf)*self.bps
  self.dataat=self.rootat+((self.entries*32+self.bps-1)//self.bps)*self.bps
  self.files={};self.walk(self.read(self.rootat,self.entries*32),self.rootat)
 def read(self,at,n):self.f.seek(at);return self.f.read(n)
 def clusters(self,c):
  seen=set();out=[]
  while 2<=c<0xfff8:
   assert c not in seen and c*2+2<=len(self.fat)
   seen.add(c);out.append(c);c=struct.unpack_from('<H',self.fat,c*2)[0]
  return out
 def chain(self,c):return b''.join(self.read(self.dataat+(x-2)*self.spc*self.bps,self.spc*self.bps) for x in self.clusters(c))
 def walk(self,data,diskat=None,path='',depth=0,dirclusters=None):
  assert depth<20
  for off in range(0,len(data),32):
   e=data[off:off+32]
   if e[0]==0:break
   if e[0]==0xe5 or e[11]==15 or e[11]&8:continue
   n=e[:8].decode('ascii',errors='replace').rstrip();ext=e[8:11].decode('ascii',errors='replace').rstrip()
   if n in ['.','..']:continue
   n+=('.'+ext if ext else '');full=path+'/'+n
   c=struct.unpack_from('<H',e,26)[0];size=struct.unpack_from('<I',e,28)[0]
   if e[11]&16:
    self.walk(self.chain(c),path=full,depth=depth+1,dirclusters=self.clusters(c))
   else:
    if diskat is not None:at=diskat+off
    else:
     k,rem=divmod(off,self.spc*self.bps);at=self.dataat+(dirclusters[k]-2)*self.spc*self.bps+rem
    self.files[full]={'cluster':c,'size':size,'dir_offset':at}
 def content(self,path):
  e=self.files[path.upper()];return self.chain(e['cluster'])[:e['size']]
 def close(self):self.f.close()
def main():
 dst=ROOT/'reports/installed-boot';dst.mkdir(exist_ok=True);report=[]
 for name in ['boot-cd-classic.img','disk.img']:
  fs=FAT16(ROOT/'vm/original-386'/name);items=[]
  for p,e in fs.files.items():
   n=p.rsplit('/',1)[-1]
   if p.count('/')==1 or n in ['NTOSKRNL.EXE','NTKRNLMP.EXE','HAL.DLL','NTDLL.DLL','WIN32K.SYS','SETUPDD.SYS']:
    b=fs.content(p);item={'guest_path':p,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
    if n in ['BOOT.INI','MENU.LST']:item['text']=b.decode('ascii',errors='replace')
    if n in ['BOOT.INI','MENU.LST','NTLDR','NTDETECT.COM','NTOSKRNL.EXE','HAL.DLL','NTDLL.DLL','WIN32K.SYS']:
     out=dst/(name+'-'+n.lower());out.write_bytes(b);item['extracted']=str(out)
    items.append(item)
  report.append({'disk':name,'active_flag':fs.read(446,1).hex(),'boot_code_marker':fs.read(fs.base,512)[0:128].hex(),'files':items,'file_count':len(fs.files)})
  fs.close()
 (ROOT/'reports/installed-boot.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
if __name__=='__main__':main()
