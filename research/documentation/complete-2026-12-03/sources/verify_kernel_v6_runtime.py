"""Verify v6 and the resolved WINSRV load in the saved, stable 386 RAM capture."""
from pathlib import Path
import sys,struct,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT.parent/'xp486-cpuid/tools/python')]
import analyze_bsod71 as mem
import pefile
capture=ROOT/'reports/kernel-v6-live2'
mem.b=(capture/'guest-ram.bin').read_bytes()
meta=json.loads((capture/'capture.json').read_text())
assert meta['stable_two_reads']
m=json.loads((ROOT/'kernel-386-v6/ntoskrnl.exe.manifest.json').read_text())
shim=(ROOT/'kernel-386-v6/ntoskrnl.exe.shim.bin').read_bytes()
assert len(shim)==m['shim_size']
assert mem.read(0x80100000+m['shim_rva'],len(shim))==shim
p=pefile.PE(str(ROOT/'kernel-386-v6/ntoskrnl.exe'),fast_load=True)
p.parse_data_directories([0])
exports={s.name.decode():0x80100000+s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
bug=struct.unpack('<5I',mem.read(exports['KiBugCheckData'],20))
assert bug==(0x50,0xfffffff0,0,0,0)
thread=mem.v32(0xffdff124);process=mem.v32(thread+0x44)
assert mem.read(process+0x1dc,16).split(b'\0')[0]==b'csrss.exe'
cr3=mem.v32(process+0x18);peb=mem.v32(process+0x18c)
assert cr3==0x11e1000
ldr=mem.v32(peb+0xc,cr3);head=ldr+0xc;node=mem.v32(head,cr3)
modules=[]
for _ in range(50):
 if node==head:break
 length=struct.unpack('<H',mem.read(node+0x2c,2,cr3))[0]
 name=mem.read(mem.v32(node+0x30,cr3),length,cr3).decode('utf-16le')
 modules.append({'name':name,'base':hex(mem.v32(node+0x18,cr3))})
 node=mem.v32(node,cr3)
else:raise AssertionError('Unbounded user loader list')
assert {'winsrv.dll','kernel32.dll','user32.dll','gdi32.dll'} <= {x['name'].lower() for x in modules}
# The new trap is in the original object-reference code, not the shim.
frame=0xfc62fd3c
assert mem.v32(frame+0x68)==exports['ObReferenceObjectByPointer']+0x10
assert mem.v32(frame+0x6c)&0xffff==8
assert mem.v32(frame+0x40)==0xffffffe8
assert mem.read(mem.v32(frame+0x68),3)==bytes.fromhex('394108')
caller_frame=mem.v32(frame+0x60)
assert mem.v32(caller_frame+8)==0
assert mem.v32(caller_frame+4)==exports['ObOpenObjectByPointer']+0x1e
assert mem.v32(0xfc62fe68+4)==0xa005fecc
assert mem.v32(0xa011235c,cr3)==exports['ObOpenObjectByPointer']
assert mem.v32(0xa0121bb4,cr3)==0
report={
 'capture':str(capture),'ram_sha256':hashlib.sha256(mem.b).hexdigest(),
 'stable_two_reads':True,'loaded_v6_shim_exact_match':True,
 'kernel_sha256':m['output_sha256'],'vm_cpu':'Am386DX40 + 387, 32 MiB, one CPU',
 'previous_winsrv_load_error_resolved':True,'csrss_process':hex(process),
 'csrss_cr3':hex(cr3),'csrss_loaded_modules':modules,
 'new_stop':[hex(x) for x in bug],
 'new_fault_address':hex(mem.v32(frame+0x68)),
 'new_fault_function':'ntoskrnl!ObReferenceObjectByPointer+0x10',
 'new_fault_instruction':'cmp dword ptr [ecx+8],eax',
 'new_fault_ecx':'0xffffffe8','new_fault_read_address':'0xfffffff0',
 'new_trap_frame':hex(frame),'object_argument':0,
 'call_chain':['win32k.sys+0x5FECC (return address)',
  'ntoskrnl!ObOpenObjectByPointer+0x1E (return address)',
  'ntoskrnl!ObReferenceObjectByPointer+0x10 (fault)'],
 'win32k_pointer_storage':'0xA0121BB4','win32k_pointer_value':0,
 'conclusion':'The original C0000135/C000001D failure was passed and WINSRV dependencies loaded. The later STOP 50 dereferences a null object passed from WIN32K initialization; finding why that global pointer is zero requires a separate trace. Full GUI setup is not yet complete.',
 'limits':['Unicorn tests validate semantics, not actual 386 instruction support; the real emulator capture confirms progress past the previous load failure.',
  'This capture establishes the new null pointer and call chain; it does not establish the origin of the null global or rule out an earlier initialization failure.']}
(ROOT/'reports/kernel-v6-runtime.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
