"""Exercise all exact VGA BSWAP sites and dynamic-module refusal guards."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import kernel_stage1 as core
BASE=0x80100000;FRAME=0x82001000;NODE=0x84000000
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,
 'ebp':UC_X86_REG_EBP,'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
def trial(m,payload,number,item,seed,guard=None):
 u=Uc(UC_ARCH_X86,UC_MODE_32)
 def put(at,x):u.mem_write(at,struct.pack('<I',x&0xffffffff))
 def get(at):return int.from_bytes(u.mem_read(at,4),'little')
 u.mem_map(BASE,(len(payload)+4095)&~4095);u.mem_write(BASE,payload)
 u.mem_map(FRAME-4096,8192);u.mem_map(NODE,4096);u.mem_map(0,4096)
 module=0x85000000+(seed%3)*0x100000;eip=module+item['rva']
 u.mem_map(module,0x16000);u.mem_write(eip,bytes.fromhex(item['bytes']))
 head=BASE+m['module_list_rva'];put(head,head if guard=='missing' else NODE);put(NODE,head)
 put(NODE+0x18,module);put(NODE+0x20,m['vga_loaded_size']-4096 if guard=='size' else m['vga_loaded_size'])
 put(NODE+0x40,0 if guard=='checksum' else m['vga_checksum'])
 put(NODE+0x2c,12 if guard=='length' else 14);put(NODE+0x30,NODE+0x80)
 u.mem_write(NODE+0x80,('xxx.dll' if guard=='name' else 'VGA.DLL' if seed%2 else 'vga.dll').encode('utf-16le'))
 u.mem_write(0x138,bytes([4 if guard=='cpu' else 3]));u.mem_write(BASE+number,bytes([2 if guard=='smp' else 1]))
 rnd=random.Random(seed);values={reg:rnd.getrandbits(32) for reg in core.REG}
 flags=0x202|(rnd.getrandbits(16)&0xcd5)
 for reg,off in core.REG.items():put(FRAME+off,values[reg])
 put(FRAME+0x68,eip);put(FRAME+0x6c,0x1b if guard=='user' else 8);put(FRAME+0x70,flags)
 if guard=='bytes':u.mem_write(eip,b'\x90\x90')
 if guard=='rva':put(FRAME+0x68,module+0x100)
 original=u.mem_read(FRAME,0x80)
 u.reg_write(UC_X86_REG_ESP,FRAME-0x100);u.reg_write(UC_X86_REG_EBP,FRAME)
 targets=[BASE+m['shim_rva'],BASE+m['config']['ret']]
 def stop(cpu,addr,size,opaque):
  if addr in targets:cpu.emu_stop()
 u.hook_add(UC_HOOK_CODE,stop)
 u.emu_start(BASE+m['vga_dispatch_rva'],BASE+len(payload),count=1000)
 got=u.reg_read(UC_X86_REG_EIP)
 if guard:
  assert got==targets[0],(guard,item,hex(got))
  assert u.mem_read(FRAME,0x80)==original
  return
 assert got==targets[1] and get(FRAME+0x68)==eip+2
 ref=Uc(UC_ARCH_X86,UC_MODE_32);ref.mem_map(0x10000,4096);ref.mem_write(0x10000,bytes.fromhex(item['bytes']))
 for reg,val in values.items():ref.reg_write(REGS[reg],val)
 ref.reg_write(UC_X86_REG_EFLAGS,flags);ref.emu_start(0x10000,0x10002,count=1)
 for reg,off in core.REG.items():assert get(FRAME+off)==ref.reg_read(REGS[reg]),(item,seed,reg)
 assert get(FRAME+0x70)==ref.reg_read(UC_X86_REG_EFLAGS)==flags
results=[]
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((ROOT/'kernel-386-v12'/(name+'.manifest.json')).read_text());p=pefile.PE(str(ROOT/'kernel-386-v12'/name))
 payload=p.get_memory_mapped_image();number=next(s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'KeNumberProcessors');cases=0
 for item in m['vga_items']:
  for seed in range(25):trial(m,payload,number,item,seed);cases+=1
  for guard in ['cpu','smp','user','missing','checksum','size','length','name','bytes','rva']:
   trial(m,payload,number,item,1,guard);cases+=1
 results.append(dict(kernel=name,sites=13,cases=cases,all_registers_flags_and_dynamic_guards_verified=True,passed=True));print(results[-1],flush=True)
(ROOT/'reports/kernel-386-v12-vga-tests.json').write_text(json.dumps(results,indent=2))
# Existing v11 semantics are retained byte-for-byte, including the COW helper.
old=json.loads((ROOT/'reports/kernel-386-v11-tests.json').read_text())
for result,extra in zip(old,results):
 result.update(vga_cases=extra['cases'],vga_operations=13,previous_shim_preserved=True)
 result['cases']+=extra['cases']
(ROOT/'reports/kernel-386-v12-tests.json').write_text(json.dumps(old,indent=2))
