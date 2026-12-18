"""Read-only confirmation of the v12 kernel, live NT execution and Setup COW isolation."""
from pathlib import Path
import sys,json,struct,hashlib
import analyze_background_threads as a
ROOT=Path(__file__).resolve().parent
label=sys.argv[1];assert label.replace('-','').isalnum()
capture=ROOT/'reports'/label
meta=json.loads((capture/'capture.json').read_text())
cpu=json.loads((capture/'cpu-state-candidates.json').read_text())['cpu_state']
a.m.b=(capture/'guest-ram.bin').read_bytes()
m=json.loads((ROOT/'kernel-386-v12/ntoskrnl.exe.manifest.json').read_text())
assert a.rd(0x80100000+m['shim_rva'],m['shim_size'])==(ROOT/'kernel-386-v12/ntoskrnl.exe.shim.bin').read_bytes()
assert a.rd(0x80100000+m['vga_dispatch_rva'],m['vga_dispatch_size'])==(ROOT/'kernel-386-v12/ntoskrnl.exe.vga.bin').read_bytes()
assert a.rd(0x80100000+m['config']['hook'],6)==b'\xe9'+struct.pack('<i',m['vga_dispatch_rva']-m['config']['hook']-5)+b'\x90'
site=m['cow_pf_call_rva'];wrapper=m['cow_wrapper_rva']
assert a.rd(0x80100000+site,5)==b'\xe8'+struct.pack('<i',wrapper-site-5)
bug=struct.unpack('<5I',a.rd(a.ex['KiBugCheckData'],20))
procs=list(a.processes());rows=[];cache=[]
for ep,name,cr3 in procs:
 row=dict(name=name,eprocess=hex(ep),cr3=hex(cr3),exit_status=hex(a.v(ep+0x68)))
 rows.append(row)
 if name.lower() not in ['csrss.exe','winlogon.exe','services.exe','lsass.exe','setup.exe']:continue
 addr=0x77df5bb8
 try:
  pde=a.m.u32(cr3+(addr>>22)*4)
  assert pde&1 and not pde&0x80
  pte=a.m.u32((pde&0xfffff000)+((addr>>12)&1023)*4)
  handle=a.v(addr,cr3)
  body=a.handle(ep,handle) if handle else 0
  prefix=a.rd(body,4).hex() if body else ''
  cache.append(dict(process=name,pte=hex(pte),pfn=hex(pte>>12),
    present=bool(pte&1),writable=bool(pte&2),cow=bool(pte&0x200),
    hklm_handle=hex(handle),object_body=hex(body),object_prefix=prefix,
    key_object=prefix=='3230796b'))
 except (ValueError,AssertionError) as e:
  cache.append(dict(process=name,error=str(e)))
_,_,csrcr3=next(x for x in procs if x[1]=='csrss.exe')
workers=a.v(0x5ff97870,csrcr3)
active_setup=any(x[1]=='setup.exe' and a.v(x[0]+0x68)==0x103 for x in procs)
live_nt=int(cpu['cs_base'],16)==0 and int(cpu['cs_selector'],16) in (8,0x1b) and int(cpu['pc'],16)>=0x10000
required=[x for x in cache if x['process'] in ('csrss.exe','winlogon.exe','services.exe','lsass.exe')]
isolated=len(required)==4 and all(x.get('present') and x.get('writable') and not x.get('cow') for x in required) and len({x.get('pfn') for x in required})==4
keys_valid=len(required)==4 and all(x.get('key_object') for x in required)
report=dict(capture=str(capture),ram_sha256=hashlib.sha256(a.m.b).hexdigest(),
 stable_two_reads=meta['stable_two_reads'],loaded_v12_shim_native_pf_hook_and_vga_dispatch_exact=True,
 kernel_sha256=m['output_sha256'],cpu_state=cpu,current_flat_nt_execution=live_nt,
 bugcheck_data=[hex(x) for x in bug],csrsrv_worker_count=workers,
 active_processes=rows,graphical_setup_active=active_setup,
 advapi_root_cache_pages=cache,process_private_writable_pages=isolated,registry_key_handles_valid=keys_valid,
 limits=['A running snapshot does not establish stopped-machine consistency.',
 'An active Setup process does not establish completion of the installation.'])
(ROOT/'reports/kernel-v12-runtime.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
assert live_nt,'Current CPU is not in flat NT execution'
assert bug==(0,0,0,0,0),'A new bugcheck occurred'
assert workers>0,'CSR workers have not initialized'
assert active_setup,'Graphical Setup is not active'
assert isolated,'ADVAPI cache pages are not private and writable in each core process'
assert keys_valid,'A cached HKLM handle is not a valid key object'
