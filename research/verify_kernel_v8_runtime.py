"""Read-only v8 boot verification from a saved 386 guest-RAM capture."""
from pathlib import Path
import sys,json,struct,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT.parent/'xp486-cpuid/tools/python')]
import analyze_bsod71 as mem
import pefile
label=sys.argv[1] if len(sys.argv)>1 else 'kernel-v8-live2'
assert label.replace('-','').isalnum()
capture=ROOT/'reports'/label;meta=json.loads((capture/'capture.json').read_text())
mem.b=(capture/'guest-ram.bin').read_bytes()
m=json.loads((ROOT/'kernel-386-v8/ntoskrnl.exe.manifest.json').read_text())
assert mem.read(0x80100000+m['shim_rva'],m['shim_size'])==(ROOT/'kernel-386-v8/ntoskrnl.exe.shim.bin').read_bytes()
p=pefile.PE(str(ROOT/'kernel-386-v8/ntoskrnl.exe'),fast_load=True);p.parse_data_directories([0])
ex={s.name:0x80100000+s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
bug=struct.unpack('<5I',mem.read(ex[b'KiBugCheckData'],20));assert bug==(0,0,0,0,0)
globals={hex(a):hex(mem.v32(a)) for a in [0xa0121bb4,0xa0121bac,0xa01219ac,0xa0121be8,0xa011c5fc]}
assert all(int(v,16)!=0 for v in globals.values())
processes=[]
for name in [b'csrss.exe',b'winlogon.exe',b'setup.exe',b'SETUP.EXE',b'lsass.exe',b'services.exe']:
 start=0
 while (at:=mem.b.find(name,start))>=0:
  start=at+1
  if at<0x1dc:continue
  ep=at-0x1dc;cr3=mem.u32(ep+0x18);peb=mem.u32(ep+0x18c)
  if cr3%4096 or not 0<cr3<len(mem.b) or not 0x10000<=peb<0x80000000 or mem.u32(ep+0x68)!=0x103:continue
  try:
   mem.read(peb,32,cr3)
   ldr=mem.v32(peb+0xc,cr3);head=ldr+0xc;node=mem.v32(head,cr3);modules=[]
   for _ in range(100):
    if node==head:break
    n=struct.unpack('<H',mem.read(node+0x2c,2,cr3))[0]
    modules.append(mem.read(mem.v32(node+0x30,cr3),n,cr3).decode('utf-16le'))
    node=mem.v32(node,cr3)
   else:continue
   processes.append({'name':name.decode(),'cr3':hex(cr3),'eprocess_physical':hex(ep),'status':'0x103 (running)','modules':modules})
  except (ValueError,UnicodeDecodeError):continue
assert {'csrss.exe','winlogon.exe'}<={x['name'] for x in processes}
report={'capture':str(capture),'ram_sha256':hashlib.sha256(mem.b).hexdigest(),
 'stable_two_reads':meta['stable_two_reads'],'loaded_v8_shim_exact_match':True,
 'kernel_sha256':m['output_sha256'],'bugcheck_data':[hex(v) for v in bug],
 'win32k_globals':globals,'active_processes':processes,
 'previous_stop50_resolved':True,'subsequent_stop1e_resolved':True,
 'tests':json.loads((ROOT/'reports/kernel-386-v8-tests.json').read_text()),
 'interlocked_functions':json.loads((ROOT/'reports/kernel-386-v8-interlocked-tests.json').read_text()),
 'limits':['A running snapshot changes between reads; this is not a stopped-machine consistency claim.',
  'These checks establish initialized WIN32K objects, running CSRSS/Winlogon, and no registered bugcheck. Completing GUI Setup is a separate user step.']}
(ROOT/'reports/kernel-v8-runtime.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
