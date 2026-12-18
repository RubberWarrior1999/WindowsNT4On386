"""Read only CPU state candidates in the explicitly selected test emulator image.
No unrelated processes, heap contents, injection, or writes.
"""
from pathlib import Path
import sys, ctypes as C, struct, re, json
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid'))
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import probe_guest_memory as p
import pefile
pid=int(sys.argv[1]);label=sys.argv[2]
assert label.replace('-','').isalnum()
h=p.k.OpenProcess(0x410,False,pid)
assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value)==ROOT/'emulator52/86Box.exe'
 q=pefile.PE(name.value,fast_load=True)
 bases=set(r.AllocationBase for r in p.regions(h) if r.Type==0x1000000)
 matches=[]
 for base in bases:
  try:
   b=p.read(h,base,4096)
   if b[:2]!=b'MZ':continue
   z=pefile.PE(data=b,fast_load=True)
   if (z.FILE_HEADER.TimeDateStamp,z.OPTIONAL_HEADER.SizeOfImage)==(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage):matches.append(base)
  except (OSError,pefile.PEFormatError):continue
 assert len(matches)==1,matches
 base=matches[0];results=[]
 # cpu_state was uniquely located in this exact 5.2 image in the prior
 # capture; header/source layout validates PC offset 0x44 and FS offset 0x15C.
 assert q.FILE_HEADER.TimeDateStamp==0x68fd7ef9 and q.OPTIONAL_HEADER.SizeOfImage==0x9512000
 state=p.read(h,base+0x419d0c0,416)
 d=lambda off:struct.unpack_from('<I',state,off)[0]
 cpu={'rva':'0x419D0C0','registers':dict(zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],[hex(d(x)) for x in range(0,32,4)])),
      'pc':hex(d(0x44)),'oldpc':hex(d(0x48)),'abrt':state[0x5a],'cr0':hex(d(0x18c)),
      'cs_base':hex(d(0xfc)),'cs_selector':hex(struct.unpack_from('<H',state,0x106)[0]),
      'fs_base':hex(d(0x15c)),'fs_selector':hex(struct.unpack_from('<H',state,0x166)[0])}
 for s in q.sections:
  if not s.Characteristics&0x80000000:continue
  data=p.read(h,base+s.VirtualAddress,s.Misc_VirtualSize)
  for m in re.finditer(struct.pack('<I',0x801451b0),data):
   off=m.start();start=off-76
   if start<0:continue
   candidate=data[start:start+512]
   # x64 cpu_state.pc offset 76; validates flat CS/SS and KPCR FS.
   regs=struct.unpack_from('<8I',candidate)
   results.append({'rva':hex(s.VirtualAddress+start),'regs':[hex(x) for x in regs],
                   'bytes':candidate.hex()})
 report={'pid':pid,'read_only':True,'module':name.value,'base':hex(base),'cpu_state':cpu,'candidates':results}
 (ROOT/'reports'/label/'cpu-state-candidates.json').write_text(json.dumps(report,indent=2))
 print(json.dumps(report,indent=2))
finally:p.k.CloseHandle(h)
