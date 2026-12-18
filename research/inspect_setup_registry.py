"""Minimal read-only REGF reader for offline NT4 Setup keys."""
from pathlib import Path
import struct,sys,json
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent
class Hive:
 def __init__(self,b):
  self.b=b;assert b[:4]==b'regf';self.root=self.u32(0x24)
 def u16(self,at):return struct.unpack_from('<H',self.b,at)[0]
 def u32(self,at):return struct.unpack_from('<I',self.b,at)[0]
 def cell(self,off):
  at=0x1000+off;size=struct.unpack_from('<i',self.b,at)[0]
  assert size<0 and at-size<=len(self.b)
  return at+4
 def name(self,off):
  at=self.cell(off);assert self.b[at:at+2]==b'nk'
  raw=self.b[at+0x4c:at+0x4c+self.u16(at+0x48)]
  return raw.decode('latin1' if self.u16(at+2)&0x20 else 'utf-16le')
 def index(self,off):
  at=self.cell(off);sig=self.b[at:at+2];count=self.u16(at+2)
  assert sig in [b'lf',b'lh',b'li',b'ri']
  for k in range(count):
   child=self.u32(at+4+k*(8 if sig in [b'lf',b'lh'] else 4))
   if sig==b'ri':yield from self.index(child)
   else:yield child
 def child(self,off,name):
  at=self.cell(off)
  if not self.u32(at+0x14):raise KeyError(name)
  return next(x for x in self.index(self.u32(at+0x1c)) if self.name(x).lower()==name.lower())
 def key(self,path):
  off=self.root
  for name in path.split('\\'):off=self.child(off,name)
  return off
 def value_data(self,x):
  length=self.u32(x+4)
  if length&0x80000000:
   assert length&0x7fffffff<=4
   return self.b[x+8:x+8+(length&0x7fffffff)]
  if not length:return b''
  ptr=self.cell(self.u32(x+8))
  if length>16344 and self.b[ptr:ptr+2]==b'db' and self.u32(0x18)>=5:
   count=self.u16(ptr+2);assert count==(length+16343)//16344
   ls=self.cell(self.u32(ptr+4));out=bytearray()
   for i in range(count):
    segment=self.cell(self.u32(ls+4*i));n=min(16344,length-len(out))
    capacity=-struct.unpack_from('<i',self.b,segment-4)[0]-4
    assert n<=capacity;out.extend(self.b[segment:segment+n])
   assert len(out)==length
   return bytes(out)
  capacity=-struct.unpack_from('<i',self.b,ptr-4)[0]-4
  assert length<=capacity
  return self.b[ptr:ptr+length]
 def values(self,off):
  at=self.cell(off);count=self.u32(at+0x24);out={}
  if not count:return out
  ls=self.cell(self.u32(at+0x28))
  for k in range(count):
   x=self.cell(self.u32(ls+4*k));assert self.b[x:x+2]==b'vk'
   n=self.u16(x+2);name=self.b[x+0x14:x+0x14+n].decode('latin1' if self.u16(x+0x10)&1 else 'utf-16le')
   length=self.u32(x+4);kind=self.u32(x+0xc)
   ptr=x+8 if length&0x80000000 else self.cell(self.u32(x+8)) if length else 0
   raw=self.value_data(x)
   value=int.from_bytes(raw,'little') if kind==4 else raw.decode('utf-16le').rstrip('\0') if kind in [1,2,7] else raw.hex()
   out[name]=dict(type=kind,value=value,vk_offset=hex(x),data_offset=hex(ptr),length=length&0x7fffffff)
  return out
if __name__=='__main__':
 for version in sys.argv[1:] or ['v6','v8','v9']:
  fs=FAT16(ROOT/f'vm/original-386/disk-386-{version}.img')
  for path in ['/WINNT/SYSTEM32/CONFIG/SYSTEM','/WINNT/SYSTEM32/CONFIG/SYSTEM.ALT']:
   if path not in fs.files:continue
   h=Hive(fs.content(path));print(json.dumps(dict(disk=version,path=path,root=h.name(h.root),setup=h.values(h.key('Setup'))),indent=2))
  fs.close()
