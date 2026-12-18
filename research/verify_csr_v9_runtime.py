"""Read-only v9 check: exact loaded shim, CSR workers and active graphical Setup."""
from pathlib import Path
import sys,json,struct,hashlib
import analyze_background_threads as a
ROOT=Path(__file__).resolve().parent
label=sys.argv[1];assert label.replace('-','').isalnum()
capture=ROOT/'reports'/label;meta=json.loads((capture/'capture.json').read_text())
a.m.b=(capture/'guest-ram.bin').read_bytes()
m=json.loads((ROOT/'kernel-386-v9/ntoskrnl.exe.manifest.json').read_text())
assert a.rd(0x80100000+m['shim_rva'],m['shim_size'])==(ROOT/'kernel-386-v9/ntoskrnl.exe.shim.bin').read_bytes()
bug=struct.unpack('<5I',a.rd(a.ex['KiBugCheckData'],20))
procs=list(a.processes());rows=[]
for ep,name,cr3 in procs:
 row=dict(name=name,eprocess=hex(ep),cr3=hex(cr3),exit_status=hex(a.v(ep+0x68)),threads=[])
 for th in a.threads(ep):
  entry=dict(address=hex(th),state=a.rd(th+0x2d,1).hex())
  try:
   end=a.v(th+0x18);entry.update(saved_eip=hex(a.v(end-0x94)),saved_esp=hex(a.v(end-0x88)))
  except ValueError:pass
  row['threads'].append(entry)
 rows.append(row)
_,_,csrcr3=next(x for x in procs if x[1]=='csrss.exe')
workers=a.v(0x5ff97870,csrcr3);available=a.v(0x5ff97874,csrcr3)
report=dict(capture=str(capture),ram_sha256=hashlib.sha256(a.m.b).hexdigest(),
 stable_two_reads=meta['stable_two_reads'],loaded_v9_shim_exact_match=True,
 kernel_sha256=m['output_sha256'],bugcheck_data=[hex(x) for x in bug],
 csrsrv_worker_count=workers,csrsrv_available_worker_count=available,
 active_processes=rows,graphical_setup_active=any(x[1]=='setup.exe' for x in procs),
 limits=['Running RAM snapshots are not stopped-machine consistency claims.',
  'An active Setup process establishes progress beyond the background hang; wizard completion remains separate.'])
(ROOT/'reports/kernel-v9-runtime.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
assert bug==(0,0,0,0,0),'A new bugcheck occurred'
assert workers>0,'CSR request worker initialization has not completed'
assert report['graphical_setup_active'],'Graphical Setup is not active yet'
