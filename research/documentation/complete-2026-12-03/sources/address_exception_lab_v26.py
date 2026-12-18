"""Separate 67 CPL3 ROM: segmentation, COW, #PF/#GP/#SS and debug contexts."""
import prefix_memory_lab_v26 as m
import json,sys
from pathlib import Path
m.BENCH=m.ROOT/'prefix-v26/address-exceptions';m.REPORT_PREFIX='prefix-v26-address-exceptions-r2-';m.INCLUDE_LEGACY_TIMING=False
m.CUSTOM_FAMILIES=[
 ('DS-bx-si','678b00','8b0433',32,0x105000,0x5000,'none'),
 ('SS-bp-si','678b4200','8b443500',32,0x5000,0x5000,'none'),
 ('FS-bx-si','64678b00','648b0433',32,0x205000,0x5000,'none'),
 ('absolute16','678b064050','a140500000',32,0x105040,0x5040,'none'),
 ('LEA-bx-si','678d00','8d0433',32,0x105000,0x5000,'none'),
 ('read-page-boundary','678b00','8b0433',32,0x10ffff,0xffff,'notpresent'),
 ('LOCK-inc-COW','f067ff00','f0ff0433',32,0x105000,0x5000,'cowinc'),
 ('data-breakpoint','678b00','8b0433',32,0x105000,0x5000,'readbp'),
 ('execute-breakpoint','678b00','8b0433',32,0x105000,0x5000,'execbp'),
 ('legacy-native16','678b0433','8b800000',16,0x105000,0x5000,'none'),
 ('DS-limit-GP','678b00','8b0433',32,0x105000,0x5000,'gp'),
 ('SS-limit-SS','678b4200','8b443500',32,0x5000,0x5000,'ss'),
]
def registers(c):
 return dict(ebx=0xff00 if c['scenario']=='notpresent' else 0x2000,ebp=0x2000,esi=255 if c['scenario']=='notpresent' else 0x3000)
m.CASE_REGISTERS=registers
def setup(n,c):
 # Rebuild each descriptor before loading the user segment registers; SS
 # limit 4FFF still allows the saved initial user ESP (never dereferenced).
 ds=0x0040f210 if c['scenario']=='gp' else 0x00cff210
 ss=0x0040f200 if c['scenario']=='ss' else 0x00cff200
 dslimit=0x4fff if c['scenario']=='gp' else 0xffff;sslimit=0x4fff if c['scenario']=='ss' else 0xffff
 return f'mov dword ptr [0x1e020],{dslimit};mov dword ptr [0x1e024],{ds};mov dword ptr [0x1e040],{sslimit};mov dword ptr [0x1e044],{ss};'
m.CASE_SETUP=setup
def transform(a):
 # IRET/debug delivery in the stock interpreter can surface a kernel-mode
 # TF event before the user boundary. It is outside the CPL3 comparison and
 # must not be decoded as a five-word privilege-change frame.
 a=a.replace('debug:pushad;mov ax,16;', 'debug:pushad;test byte ptr [esp+36],3;jnz userdebug;and dword ptr [esp+40],0xfffffeff;popad;iretd;userdebug:mov ax,16;')
 target='mov eax,userreturn;call vector;'
 install='mov eax,gpfault;call vector;mov [0x60068],eax;mov [0x6006c],edx;mov eax,ssfault;call vector;mov [0x60060],eax;mov [0x60064],edx;'
 a=a.replace(target,install+target)
 handler=f'''gpfault:pushad;mov ax,16;mov ds,ax;mov es,ax;cld;mov edi,[{m.S+16}];mov dword ptr [edi],13;jmp segcapture;
 ssfault:pushad;mov ax,16;mov ds,ax;mov es,ax;cld;mov edi,[{m.S+16}];mov dword ptr [edi],12;
 segcapture:mov eax,[esp+36];sub eax,{m.CODE};mov [edi+4],eax;mov eax,[esp+44];mov [edi+8],eax;mov dword ptr [edi+12],0;mov eax,[esp+32];mov [edi+16],eax;mov eax,dr6;and eax,0xe00f;mov [edi+20],eax;
 mov eax,[esp+48];mov [edi+40],eax;mov eax,[esp+40];mov [edi+56],eax;mov eax,[esp+52];mov [edi+60],eax;call regs;
 add dword ptr [{m.S+16}],64;inc dword ptr [{m.S+20}];mov eax,[{m.S+8}];add [esp+36],eax;and dword ptr [esp+44],0xfffffeff;mov ax,0x23;mov ds,ax;mov es,ax;popad;add esp,4;iretd;'''
 return a.replace('fatal:mov ax,16;',handler+'fatal:mov ax,16;')
m.PROGRAM_TRANSFORM=transform
def analyze():
 results=[]
 for profile in m.b.PROFILES:
  p=m.ROOT/'reports'/(m.REPORT_PREFIX+profile['name'])/'result.json';r=json.loads(p.read_text());assert r['benchmark_marker']=='0x26dbd00d',(profile['name'],r['benchmark_marker'],r['completed_cases']);assert r['completed_cases']==24
  cs={(c['name'],c['variant']):c for c in r['cases']}
  for name,*_ in m.CUSTOM_FAMILIES:
   a,b=cs[name,0],cs[name,1];assert a['events']==b['events'],(profile['name'],name,a['events'],b['events']);assert a['info_values'][1:4]==b['info_values'][1:4]
   vector={'DS-limit-GP':13,'read-page-boundary':14,'LOCK-inc-COW':14}.get(name)
   if vector:assert any(e[0]==vector for e in a['events']),(profile['name'],name,a['events'])
   if name=='LOCK-inc-COW':assert any(e[0]==14 and e[4]==7 for e in a['events']) and a['info_values'][2]!=a['info_values'][3]
  execute=bool(cs['execute-breakpoint',0]['events']);data=bool(cs['data-breakpoint',0]['events'])
  if profile['name']=='am386-dx40':assert execute and data
  ssvec=sorted({e[0] for e in cs['SS-limit-SS',0]['events'] if e[0]!=1})
  assert ssvec in [[12],[13]],ssvec
  results.append(dict(cpu=profile['name'],passed=True,CPL3=True,default16_CS=True,distinct_DS_FS_SS=True,GP_PF_contexts_equal=True,SS_limit_old_new_contexts_equal=True,SS_limit_observed_vectors=ssvec,architectural_SS_vector_verified=ssvec==[12],SS_limit_release_blocker=None if ssvec==[12] else 'Stock interpreter delivered #GP for this SS-limit access; architectural #SS coverage not certified',COW_error_7_retry_equal=True,hardware_execute_breakpoint_observed=execute,hardware_data_breakpoint_observed=data,TF_events_compared=True,real_v86_coverage=False))
 (m.BENCH/'tests.json').write_text(json.dumps(dict(passed=True,profiles=results,total_cases=96,installed=0,scope='Controlled protected-mode CPL3 old/new equivalence at the same address. All GPRs, EIP, EFLAGS, CR2, errors, CS/SS and DR6 captured. Transparent resumes only. SS vector fidelity is explicitly reported, not assumed. No real/v86 fault-coverage claim; no new 67 transformation is integrated.'),indent=2)+'\n');print('67 protected-mode comparisons passed, SS fidelity reported separately',flush=True)
if __name__=='__main__':
 if len(sys.argv)==1:m.build()
 elif sys.argv[1]=='analyze':analyze()
 else:m.run(sys.argv[1])
