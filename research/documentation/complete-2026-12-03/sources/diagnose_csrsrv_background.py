"""Verify saved evidence for the CSRSRV connection hang, without live changes."""
import json,hashlib,struct
from pathlib import Path
import analyze_background_threads as a
ROOT=Path(__file__).resolve().parent
rows=[]
for label in ['kernel-v8-background','qemu-win32k-control']:
 a.m.b=(ROOT/'reports'/label/'guest-ram.bin').read_bytes()
 procs=list(a.processes());ep,_,cr3=next(x for x in procs if x[1]=='csrss.exe')
 threads=list(a.threads(ep))
 rows.append(dict(capture=label,ram_sha256=hashlib.sha256(a.m.b).hexdigest(),
  csrss_threads=len(threads),worker_count=a.v(0x5ff97870,cr3),
  available_worker_count=a.v(0x5ff97874,cr3),setup_active=any(x[1]=='setup.exe' for x in procs)))
 if label=='kernel-v8-background':
  record=struct.unpack_from('<5I',a.m.b,0x175de14)
  assert record==(0xc000001e,0,0,0x5ff922ee,0)
  assert a.rd(0x5ff922ee,4,cr3)==bytes.fromhex('f00fc101')
  ep,_,cr3=next(x for x in procs if x[1]=='winlogon.exe');th=next(a.threads(ep))
  assert a.v(a.v(th+0x18)-0x94)==0x77f6788f
  length=int.from_bytes(a.rd(0x77fa9160,2,cr3),'little')
  port=a.rd(a.v(0x77fa9164,cr3),length,cr3).decode('utf-16le')
  assert port=='\\Windows\\ApiPort'
  rows[-1].update(exception_record_physical='0x175de14',exception=[hex(x) for x in record],
   failing_instruction='CSRSRV+22EE: LOCK XADD [ECX], EAX',winlogon_wait='NtConnectPort',port=port)
assert rows[0]['worker_count']==0 and not rows[0]['setup_active']
assert rows[1]['worker_count']>0 and rows[1]['setup_active']
report=dict(captures=rows,
 conclusion='The CSR API request thread faults at its first inline LOCK XADD while incrementing its worker counter. No request workers remain. Winlogon waits for a Windows ApiPort connection, so graphical Setup never starts. The 486 control has workers and Setup.',
 correction='v9 handles all eleven exact inline CSRSRV XADD sites through the existing guarded user-mode emulation and native paging paths.',
 limitation='These offline captures identify this hang; completion of Setup still requires a real 386 runtime check.')
(ROOT/'reports/csrsrv-background-diagnosis.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
