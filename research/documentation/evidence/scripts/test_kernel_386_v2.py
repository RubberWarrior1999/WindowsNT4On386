"""Compare every admitted XADD/CMPXCHG shim against the real instruction.
Tests arithmetic flags, all saved registers, effective addresses and refusal guards.
Unicorn is the semantic reference, not evidence of hardware 386 support.
"""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import kernel_stage1 as core
BASE=0x80100000;FRAME=0x82001000
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,
      'esp':UC_X86_REG_ESP,'ebp':UC_X86_REG_EBP,'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
MASK=core.FLAGMASK
CACHE={}
def u32(b):return int.from_bytes(b,'little')
def put(u,a,x):u.mem_write(a,struct.pack('<I',x&0xffffffff))
def get(u,a):return u32(u.mem_read(a,4))
def trial(m,item,seed,guard=None):
 rng=random.Random(seed);values={r:rng.getrandbits(32) for r in REGS};values['esp']=FRAME+0x74
 old=[0,1,0x7fffffff,0x80000000,0xffffffff][seed%5]
 if 'memory' in item:
  mem=item['memory'];base=mem['base'];index=mem['index'];disp=mem['displacement']
  if index:values[index]=0
  if base and base!='esp':
   if base==index:values[base]=0x81000000//(mem['scale']+1)
   else:values[base]=(0x81000040-disp)&0xffffffff
  ea=(disp+(values[base] if base else 0)+(values[index]*mem['scale'] if index else 0))&0xffffffff
  assert ea>=0x80000000
 else:ea=None
 if item['op']=='cmpxchg':
  if ea is None:old=values[item['dest_register']]
  values['eax']=old if seed%2==0 else old^0x80000000
 flags=0x202|(rng.getrandbits(16)&MASK)|(0x400 if seed%2 else 0)
 u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
 def mapping(addr,size):
  lo=addr&~4095;hi=(addr+size+4095)&~4095
  missing=[page for page in range(lo,hi,4096) if page not in mapped]
  while missing:
   start=missing.pop(0);end=start+4096
   while missing and missing[0]==end:missing.pop(0);end+=4096
   u.mem_map(start,end-start);mapped.update(range(start,end,4096))
 if m['name'] not in CACHE:
  import pefile
  payload=(ROOT/'kernel-386-v2'/m['name']).read_bytes()
  p=pefile.PE(data=payload,fast_load=True);p.parse_data_directories([0])
  number=next(x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'KeNumberProcessors')
  CACHE[m['name']]=(payload,number)
 payload,number=CACHE[m['name']]
 mapping(BASE,len(payload));u.mem_write(BASE,payload)
 mapping(0,4096);u.mem_write(0x138,bytes([4 if guard=='cpu' else 3]))
 mapping(FRAME-4096,8192)
 u.mem_write(BASE+number,bytes([2 if guard=='smp' else 1]))
 for r,off in core.REG.items():put(u,FRAME+off,values[r])
 put(u,FRAME+0x68,BASE+item['rva']);put(u,FRAME+0x6c,0x1b if guard=='user' else 8)
 put(u,FRAME+0x70,flags)
 if guard=='bytes':u.mem_write(BASE+item['rva'],b'\x90')
 if ea is not None:
  mapping(ea,4);put(u,ea,old)
  pde=0xc0300000+(ea>>22)*4;pte=0xc0000000+((ea>>10)&0x3ffffc)
  mapping(pde,4);mapping(pte,4)
  put(u,pde,0 if guard=='pde_missing' else 0x01000083 if guard=='large' else 0x01000003)
  put(u,pte,0x01000001 if guard=='readonly' else 0x01000007 if guard=='user_page' else 0x000b8003 if guard=='vga' else 0x02000003 if guard=='outside_ram' else 0x01000003)
  if guard=='cross_page':
   assert item['memory']['base'] and not item['memory']['index']
   r=item['memory']['base'];values[r]+=0xffd-(ea&4095);put(u,FRAME+core.REG[r],values[r]);ea=(ea&~4095)+0xffd
   mapping(ea,4)
  if guard=='low_address':
   assert item['memory']['base'] and not item['memory']['index']
   r=item['memory']['base'];values[r]=(0x70000040-item['memory']['displacement'])&0xffffffff;put(u,FRAME+core.REG[r],values[r])
 u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,FRAME-0x100)
 u.reg_write(UC_X86_REG_EFLAGS,2);u.reg_write(UC_X86_REG_CR3,0x123000)
 targets=[BASE+m['config'][x] for x in ['ret','fallback','fallthrough']]
 def stop(cpu,address,size,data):
  if address in targets:cpu.emu_stop()
 u.hook_add(UC_HOOK_CODE,stop)
 u.emu_start(BASE+m['shim_rva'],BASE+len(payload),count=10000)
 got=u.reg_read(UC_X86_REG_EIP)
 if guard:
  assert got in targets[1:],(guard,item,hex(got))
  assert get(u,FRAME+0x68)==BASE+item['rva']
  assert get(u,FRAME+0x70)==flags
  return
 assert got==targets[0],(item,hex(got))
 assert get(u,FRAME+0x68)==BASE+item['rva']+item['size']
 if item['op']=='invlpg':
  assert u.reg_read(UC_X86_REG_CR3)==0x123000
  assert get(u,FRAME+0x70)==flags
  return
 ref=Uc(UC_ARCH_X86,UC_MODE_32);ref.mem_map(0x10000,4096)
 ref.mem_write(0x10000,bytes.fromhex(item['bytes']))
 if ea is not None:
  ref.mem_map(ea&~4095,4096);put(ref,ea,old)
 for r,reg in REGS.items():ref.reg_write(reg,values[r])
 ref.reg_write(UC_X86_REG_EFLAGS,flags)
 ref.emu_start(0x10000,0x10000+item['size'],count=1)
 for r,off in core.REG.items():
  assert get(u,FRAME+off)==ref.reg_read(REGS[r]),(item,seed,r,hex(get(u,FRAME+off)),hex(ref.reg_read(REGS[r])))
 assert get(u,FRAME+0x70)==ref.reg_read(UC_X86_REG_EFLAGS),(item,seed,'flags',hex(get(u,FRAME+0x70)),hex(ref.reg_read(UC_X86_REG_EFLAGS)))
 if ea is not None:assert get(u,ea)==get(ref,ea),(item,seed,'memory')
results=[]
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((ROOT/'kernel-386-v2'/(name+'.manifest.json')).read_text());cases=0
 for index,item in enumerate(m['items']):
  for seed in range(5):trial(m,item,seed);cases+=1
  if index==0:
   for guard in ['cpu','smp','user','bytes']:trial(m,item,1,guard);cases+=1
  if index%25==0:print(name,index,'operations verified',flush=True)
 memory=next(i for i in m['items'] if i['op']=='xadd' and i.get('memory',{}).get('base') in core.REG and not i['memory']['index'])
 for guard in ['pde_missing','large','readonly','user_page','vga','outside_ram','cross_page','low_address']:
  trial(m,memory,1,guard);cases+=1
 results.append({'kernel':name,'operations':len(m['items']),'cases':cases,'passed':True})
 print(results[-1],flush=True)
(ROOT/'reports/kernel-386-v2-tests.json').write_text(json.dumps(results,indent=2))
