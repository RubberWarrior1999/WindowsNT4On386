"""Reuse the validated equal-address full-register PIT harness, independently.

The v31 functions/files are not edited. This revision uses eight samples/pair
so a diversified set fits in each private 64-KiB ROM.
"""
import superopt_real_bench_v31 as reference_bench
from superopt_v32 import *
import inspect,struct,statistics,csv
b=reference_bench.b;BASE=0x30000;b.BENCH=DEST/'bench'
ROWS=[]
for r in json.loads((DEST/'fixtures.json').read_text()):
 ranked=sorted(r['alternatives'],key=lambda q:(reference.estimate(bytes.fromhex(q['new'])),q['bytes']))
 # One representative per family, plus the measured Pareto baseline implicit
 # in every pair. Unmeasured variants are retained, never called slower.
 if ranked:
  q=ranked[0];assert proof(bytes.fromhex(r['old']),bytes.fromhex(q['new']))['proved'];ROWS.append(dict(name=r['name'],old=r['old'],new=q['new'],path='controlled-register-fixture',rva=None))
for name in ['build','summary','analyze']:
 code=inspect.getsource(getattr(reference_bench,name)).replace('range(16)','range(8)').replace('SUPEROPT31-real-','SUPEROPT32-timing-')
 exec(compile(code,'<v32-independent-PIT-'+name+'>','exec'),globals())
if __name__=='__main__':
 if len(sys.argv)==1:build()
 elif sys.argv[1]=='analyze':analyze()
 else:
  import boot_86box_private_v14 as h
  name=sys.argv[1];sys.argv=[sys.argv[0],'SUPEROPT32-timing-'+name,'90'];h.main(vm_dir=b.BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
