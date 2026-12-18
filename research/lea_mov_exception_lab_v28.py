"""Private CPL3 TF/BP/segment-independent tests for LEA/MOV families."""
import prefix_memory_lab_v26 as m
from lea_mov_v28 import *
m.BENCH=DEST/'exceptions';m.REPORT_PREFIX='LEAMOV28-contexts-';m.INCLUDE_LEGACY_TIMING=False
m.CUSTOM_FAMILIES=[
 ('absolute-C7','8d0578563412','c7c078563412',32,0x13f040,0x3f040,'none'),
 ('register-8B','8d03','8bc3',32,0x13f040,0x3f040,'none'),
 ('register-89','8d03','89d8',32,0x13f040,0x3f040,'none'),
 ('partial-word','668d03','668bc3',32,0x13f040,0x3f040,'none'),
 ('address16-ZX','678d07','0fb7c3',32,0x13f040,0x3f040,'none'),
 ('partial-zero-upper-ZX','31c0668d03','31c00fb7c3',32,0x13f040,0x3f040,'none'),
 ('partial-sign-upper-SX','b8ffffffff668d03','b8ffffffff0fbfc3',32,0x13f040,0x3f040,'none'),
 ('constant-predecessor','be305634128d864e000000','be30563412c7c07e563412',32,0x13f040,0x3f040,'none'),
 ('correlation-cancel','33d28bd8f7db8d0403','33d28bd8f7db0fb7c2',32,0x13f040,0x3f040,'none'),
 ('absolute16-C7','8d063412','c7c03412',16,0x13f040,0x3f040,'none'),
 ('native16-copy','8d07','8bc3',16,0x13f040,0x3f040,'none'),
 ('no-data-access','8d0540f01300','c7c040f01300',32,0x13f040,0x3f040,'readbp'),
 ('execute-breakpoint','8d0578563412','c7c078563412',32,0x13f040,0x3f040,'execbp'),
]
m.CASE_REGISTERS=lambda c:dict(ebx=0xabcdff01,ebp=0x8765f001,esi=0x12340002)
def analyze():
 rows=[]
 for cpu in m.b.PROFILES:
  path=ROOT/'reports'/(m.REPORT_PREFIX+cpu['name'])/'result.json';r=json.loads(path.read_text());assert r['benchmark_marker']=='0x26dbd00d' and r['completed_cases']==26
  cs={(q['name'],q['variant']):q for q in r['cases']}
  for name,*_ in m.CUSTOM_FAMILIES:
   a,b=cs[name,0],cs[name,1];assert a['events']==b['events'],(cpu['name'],name,a['events'],b['events']);assert a['info_values'][1:4]==b['info_values'][1:4]
   assert all(e[0]==1 and e[14] in [27,51] for e in a['events'])
  assert not cs['no-data-access',0]['events'] and not cs['no-data-access',1]['events']
  observed=bool(cs['execute-breakpoint',0]['events'])
  if cpu['name']=='am386-dx40':assert observed
  rows.append(dict(cpu=cpu['name'],passed=True,TF_contexts_equal=True,complete_GPR_EFLAGS_EIP_CS_SS_DR6=True,default16_passed=True,no_data_watchpoint_access=True,hardware_execute_breakpoint_observed=observed,actual_data_fault_claim=False))
 (m.BENCH/'tests.json').write_text(json.dumps(dict(passed=True,profiles=rows,total_cases=104,scope='Same instruction addresses/individual sizes under transparent protected-mode CPL3 resumes. Nonzero high halves and TF flags deliberately seeded. Register/immediate MOV introduces no data access, so data #PF/COW is not claimed as a target-operation test. Execute BP observed on Am386 only; no unsupported coverage claimed for profiles without events.'),indent=2)+'\n');print('LEA/MOV actual contexts passed on four CPUs',flush=True)
if __name__=='__main__':
 if len(sys.argv)==1:m.build()
 elif sys.argv[1]=='analyze':analyze()
 else:m.run(sys.argv[1])
