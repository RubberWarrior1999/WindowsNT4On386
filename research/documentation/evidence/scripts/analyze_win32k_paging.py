"""Reproduce the pre/post paging-fix evidence from the two saved 386 captures."""
from pathlib import Path
import sys,json,struct,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT.parent/'xp486-cpuid/tools/python')]
import analyze_bsod71 as mem
import pefile
records=[]
for version,label in [('v6','kernel-v6-live2'),('v7','kernel-v7-live2')]:
 capture=ROOT/'reports'/label;meta=json.loads((capture/'capture.json').read_text())
 assert meta['stable_two_reads']
 mem.b=(capture/'guest-ram.bin').read_bytes()
 m=json.loads((ROOT/f'kernel-386-{version}/ntoskrnl.exe.manifest.json').read_text())
 assert mem.read(0x80100000+m['shim_rva'],m['shim_size'])==(ROOT/f'kernel-386-{version}/ntoskrnl.exe.shim.bin').read_bytes()
 p=pefile.PE(str(ROOT/f'kernel-386-{version}/ntoskrnl.exe'),fast_load=True);p.parse_data_directories([0])
 exports={s.name:0x80100000+s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
 process=mem.v32(mem.v32(0xffdff124)+0x44);cr3=mem.v32(process+0x18)
 assert mem.read(process+0x1dc,16).split(b'\0')[0]==b'csrss.exe'
 globals={}
 for a in [0xa0121bb4,0xa0121bac,0xa01219ac,0xa0121be8,0xa011c5fc]:
  try:globals[hex(a)]=hex(mem.v32(a,cr3))
  except ValueError:globals[hex(a)]='nonresident; value not inferred'
 code=mem.v32(0xa0112218,cr3)
 assert code==exports[b'InterlockedDecrement']
 assert mem.read(code,10)==bytes.fromhex('b8ffffffff0fc10148c3')
 counter=0xa011c640;pde=mem.u32(cr3+(counter>>22)*4)
 pte=mem.u32((pde&0xfffff000)+((counter>>12)&1023)*4)
 records.append({'version':version,'capture':str(capture),'stable_two_reads':True,
  'ram_sha256':hashlib.sha256(mem.b).hexdigest(),'loaded_shim_verified':True,
  'bugcheck':[hex(v) for v in struct.unpack('<5I',mem.read(exports[b'KiBugCheckData'],20))],
  'win32k_globals':globals,'initialization_counter':'0xa011c640',
  'counter_pte':hex(pte),'counter_resident':bool(pte&1)})
assert records[0]['win32k_globals']['0xa0121bb4']=='0x0'
assert records[1]['win32k_globals']['0xa0121bb4']!='0x0'
assert records[1]['win32k_globals']['0xa0121bac']!='0x0'
assert records[1]['win32k_globals']['0xa0121be8']=='0x1'
report={'captures':records,
 'confirmed_effect':'Native kernel paging retry changes WIN32K from no initialized section to a real section object and mapped global table, passing the prior STOP 50.',
 'v6_problem':'A kernel Interlocked operand on a nonresident page fell back to illegal-instruction handling instead of the native page fault and retry. WIN32K initialization was incomplete before it received GUI callbacks.',
 'v7_followup':'WIN32K now initializes its section; later STOP 1E C0000005 at A005FF2C reads offset 8 of another null initialization pointer A011C5FC. Its own twelve XADD/CMPXCHG and three BSWAP instructions need controlled 386 emulation.',
 'v8_strategy':'Extend the exact-image module allowlist to WIN32K atomic and BSWAP sites, retaining kernel/user paging paths and instruction guards.',
 'control':'QEMU 486 with source v6 and snapshot disks reaches the graphical Setup wizard; screen-120.png and guest-ram.bin are in reports/qemu-win32k-control. This controls for media/disk content, not all machine differences.'}
(ROOT/'reports/win32k-paging-diagnosis.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
