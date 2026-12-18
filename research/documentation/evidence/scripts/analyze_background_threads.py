"""Offline thread and LPC comparison; transition pages read only for forensics."""
import sys,struct,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import analyze_bsod71 as m
import pefile
p=pefile.PE(str(ROOT/'kernel-386-v8/ntoskrnl.exe'))
ex={s.name.decode():s.address+0x80100000 for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
def rd(a,n,c=0x30000):
 out=b''
 while n:
  d=m.u32(c+(a>>22)*4)
  if not d&1:raise ValueError(f'PDE absent {a:08x}')
  if d&0x80:
   at=(d&0xffc00000)+(a&0x3fffff)
  else:
   t=m.u32((d&0xfffff000)+((a>>12)&1023)*4)
   if not t&0x801:raise ValueError(f'PTE neither present nor transition {a:08x}: {t:08x}')
   at=(t&0xfffff000)+(a&4095)
  sz=min(n,4096-(a&4095))
  if at+sz>len(m.b):raise ValueError('Physical address outside capture')
  out+=m.b[at:at+sz];a+=sz;n-=sz
 return out
def v(a,c=0x30000):return struct.unpack('<I',rd(a,4,c))[0]
def handle(ep,h):
 table=v(ep+0x104);entries=v(table+0xc)
 header=v(entries+(h>>2)*8)&~7
 return header+0x18
def processes():
 ep=v(ex['PsInitialSystemProcess']);node=ep+0x98;seen=set()
 while node not in seen:
  seen.add(node);ep=node-0x98
  if rd(ep,1)!=b'\x03':break
  yield ep,rd(ep+0x1dc,16).split(b'\0')[0].decode(),v(ep+0x18)
  node=v(node)
def threads(ep):
 head=ep+0x50;tn=v(head);seen=set()
 while tn!=head and tn not in seen:
  seen.add(tn);th=tn-0x1a4
  yield th
  tn=v(tn)
if __name__=='__main__':
 for label in sys.argv[1:] or ['kernel-v8-background','qemu-win32k-control']:
  m.b=(ROOT/'reports'/label/'guest-ram.bin').read_bytes();print('\nCAPTURE',label)
  for ep,name,cr3 in processes():
   print('PROCESS',hex(ep),name,hex(cr3))
   if name.lower() not in ['csrss.exe','winlogon.exe','setup.exe']:continue
   for th in threads(ep):
    end=v(th+0x18);ks=v(th+0x28)
    print(' THREAD',hex(th),'state',rd(th+0x2d,1).hex(),'ks',hex(ks),'end',hex(end))
    try:
     eip=v(end-0x94);esp=v(end-0x88)
     print(' USER',hex(eip),hex(esp),'stack',[hex(x) for x in struct.unpack('<12I',rd(esp,48,cr3))])
     wb=v(th+0x58);obj=v(wb+0xc)
     print(' WAIT',hex(wb),hex(v(th+0x54)),'object',hex(obj),'header',rd(obj,16).hex())
    except ValueError as e:print('not accessible',e)
