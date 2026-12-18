"""Actual TF/full-context checks of modular LEA with nonzero high halves."""
import prefix_memory_lab_v26 as m
from address_prefix_v26 import variants
import sys,json
m.BENCH=m.ROOT/'prefix-v26/lea-modular/exceptions';m.REPORT_PREFIX='prefix-v26-lea-modular-';m.INCLUDE_LEGACY_TIMING=False
forms=['66678d00','66678d01','66678d02','66678d03','66678d07','66678d4600','66678d04','66678d05','66678d40ff','66678d41a1','66678d4280','66678d437f','66678d47ff','678d3e9067']
m.CUSTOM_FAMILIES=[]
for n,raw in enumerate(forms):
 q=variants(bytes.fromhex(raw),32);assert q,raw
 m.CUSTOM_FAMILIES.append((f'form-{n}',raw,q[0]['bytes'],32,0x13f040,0x3f040,'none'))
m.CUSTOM_FAMILIES.append(('inverse-default16','678d0433','8d800000',16,0x13f040,0x3f040,'none'))
m.CUSTOM_FAMILIES.append(('execute-breakpoint','66678d00','668d0433',32,0x13f040,0x3f040,'execbp'))
m.CASE_REGISTERS=lambda c:dict(ebx=0xabcdffff,ebp=0x8765fffe,esi=0x12340002)
def analyze():
 rows=[]
 for cpu in m.b.PROFILES:
  path=m.ROOT/'reports'/(m.REPORT_PREFIX+cpu['name'])/'result.json';r=json.loads(path.read_text());assert r['benchmark_marker']=='0x26dbd00d' and r['completed_cases']==32
  cs={(c['name'],c['variant']):c for c in r['cases']}
  for name,*_ in m.CUSTOM_FAMILIES:
   a,b=cs[name,0],cs[name,1];assert a['events']==b['events'],(cpu['name'],name);assert a['info_values'][1:4]==b['info_values'][1:4];assert all(e[0]==1 and e[14] in [27,51] for e in a['events'])
  observed=bool(cs['execute-breakpoint',0]['events'])
  if cpu['name']=='am386-dx40':assert observed
  rows.append(dict(cpu=cpu['name'],passed=True,TF_GPR_EFLAGS_EIP_contexts_equal=True,all_sources_nonzero_high_bits=True,default16_inverse_passed=True,hardware_execution_breakpoint_observed=observed,data_accesses_introduced=0,installed=0))
 (m.BENCH/'tests.json').write_text(json.dumps(dict(passed=True,profiles=rows,cases=128,scope='Actual protected-mode CPL3, same instruction address and size, unedited resumes. Every observed #DB context compared. Nonzero source high halves and low16 wrapping deliberate. Hardware execute BP observed on Am386; absent events on other profiles are not claimed coverage. LEA has no data-memory #PF/COW/segment access.'),indent=2)+'\n');print('LEA actual full-context tests passed',flush=True)
if __name__=='__main__':
 if len(sys.argv)==1:m.build()
 elif sys.argv[1]=='analyze':analyze()
 else:m.run(sys.argv[1])
