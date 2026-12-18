"""Read only the RAM allocation of the specifically selected NT4 VM process."""
from pathlib import Path
import sys, ctypes as C, hashlib, json, datetime,struct
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);label=sys.argv[2]
assert label.replace('-','').isalnum()
out=ROOT/'reports'/label;out.mkdir(exist_ok=True)
assert not (out/'guest-ram.bin').exists()
size=32<<20
h=p.k.OpenProcess(0x410,False,pid)
if not h:raise C.WinError(C.get_last_error())
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value)==ROOT/'emulator52/86Box.exe'
 cfg=(ROOT/'vm/original-386/86box.cfg').read_text()
 assert 'mem_size = 32768' in cfg
 candidates=[r for r in p.regions(h) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096]
 assert len(candidates)==1,[(hex(r.BaseAddress),r.RegionSize) for r in candidates]
 base=candidates[0].BaseAddress
 data=b''.join(p.read(h,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
 if '--installed-kernel' in sys.argv:
  # The installed loader overwrites GRUB/Setup strings. Validate the mapped
  # NT kernel header instead, in this VM's known system page directory.
  va=0x80100000;pd=struct.unpack_from('<I',data,0x30000+(va>>22)*4)[0]
  assert pd&1 and (pd&0xfffff000)<size
  pt=struct.unpack_from('<I',data,(pd&0xfffff000)+((va>>12)&1023)*4)[0]
  assert pt&1 and (pt&0xfffff000)<size
  at=pt&0xfffff000;assert data[at:at+2]==b'MZ'
  pe=at+struct.unpack_from('<I',data,at+0x3c)[0]
  assert data[pe:pe+4]==b'PE\0\0'
  assert struct.unpack_from('<I',data,pe+0x34)[0]==va
 else:
  assert b'Windows NT Setup' in data or b'GRUB4DOS' in data
 second=hashlib.sha256()
 for i in range(0,size,1<<20):second.update(p.read(h,base+i,min(1<<20,size-i)))
 sha=hashlib.sha256(data).hexdigest()
finally:p.k.CloseHandle(h)
(out/'guest-ram.bin').write_bytes(data);(out/'86box.cfg').write_text(cfg)
report={'pid':pid,'process':name.value,'guest_ram_bytes':size,'host_ram_base':hex(base),
        'sha256':sha,'second_sha256':second.hexdigest(),'stable_two_reads':sha==second.hexdigest(),
        'read_only':True,'pause_confirmed':False,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
(out/'capture.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
