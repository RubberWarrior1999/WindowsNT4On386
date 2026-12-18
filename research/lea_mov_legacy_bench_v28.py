"""Actual default16-CS PIT timings for LEA/MOV word encodings."""
import prefix_memory_lab_v26 as m
from lea_mov_v28 import *
import statistics
m.BENCH=DEST/'bench-legacy16';m.REPORT_PREFIX='LEAMOV28-legacy16-';m.INCLUDE_LEGACY_TIMING=False;m.TIMING_FAMILY_NAMES={'absolute-word-C7','word-copy'}
m.CUSTOM_FAMILIES=[]
for rep in range(8):
 for name,old,new in [('absolute-word-C7','8d063412','c7c03412'),('word-copy','8d07','8bc3')]:
  def loop(body):
   raw=bytes.fromhex('b98813')+bytes.fromhex(body)*16+b'\x49';return raw+bytes([0x75,(-(16*len(bytes.fromhex(body))+3))&255])
  m.CUSTOM_FAMILIES.append((name,loop(old).hex(),loop(new).hex(),16,0x13f040,0x3f040,'timer'))
def analyze():
 rows=[]
 for profile in m.b.PROFILES:
  r=json.loads((ROOT/'reports'/(m.REPORT_PREFIX+profile['name'])/'result.json').read_text());assert r['benchmark_marker']=='0x26dbd00d' and r['completed_cases']==32
  for name in m.TIMING_FAMILY_NAMES:
   cs=[q for q in r['cases'] if q['name']==name];assert len({tuple(q['info_values'][1:4]) for q in cs})==1
   a=[q['info_values'][4] for q in cs if q['variant']==0];b=[q['info_values'][4] for q in cs if q['variant']==1]
   rows.append(dict(cpu=profile['name'],case=name,default_CS_bits=16,operations_per_sample=80000,old_ticks=a,new_ticks=b,emulated_cycles_saved=(statistics.median(a)-statistics.median(b))*profile['speed']/(1193182*80000),scope='Actual protected-mode default16 CS, CPL3, includes common IRET/INT/loop overhead; no physical hardware claim'))
 (m.BENCH/'results.json').write_text(json.dumps(dict(passed=True,samples=128,results=rows),indent=2)+'\n');print('Legacy16 per-CPU LEA/MOV timing passed',flush=True)
if __name__=='__main__':
 if len(sys.argv)==1:m.build()
 elif sys.argv[1]=='analyze':analyze()
 else:m.run(sys.argv[1])
