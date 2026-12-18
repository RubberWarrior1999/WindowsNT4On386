"""Whole real hot NT4 windows, with per-CPU alternatives kept separate."""
import superopt_timing_v32 as base
from superopt_v32 import *
import inspect,struct,statistics,csv
b=base.b;BASE=0x30000;b.BENCH=DEST/'hot-bench';ROWS=[]
for r in json.loads((DEST/'hot-constant-candidates.json').read_text()):
 ranked=sorted(r['alternatives'],key=lambda q:(q['bytes'],reference.estimate(bytes.fromhex(q['new']))));selected=ranked[:2]
 for n,q in enumerate(selected):
  assert proof(bytes.fromhex(r['old']),bytes.fromhex(q['new']))['proved']
  ROWS.append(dict(name=r['module']+'-'+hex(r['location'])+'-alt'+str(n),old=r['old'],new=q['new'],path=r['module'],rva=r['location']))
for name in ['build','summary','analyze']:
 code=inspect.getsource(getattr(base.reference_bench,name)).replace('range(16)','range(8)').replace('SUPEROPT31-real-','SUPEROPT32-hot-');exec(compile(code,'<v32-hot-PIT-'+name+'>','exec'),globals())
if __name__=='__main__':
 if len(sys.argv)==1:build()
 elif sys.argv[1]=='analyze':analyze()
 else:
  import boot_86box_private_v14 as h
  name=sys.argv[1];sys.argv=[sys.argv[0],'SUPEROPT32-hot-'+name,'90'];h.main(vm_dir=b.BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
