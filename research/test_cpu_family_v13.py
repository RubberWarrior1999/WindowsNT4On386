"""Execute the emitted admission machine code with explicit CPU models.

Unicorn supplies instruction semantics. Hooks model EFLAGS.ID/AC mutability
and CPUID responses, since a modern Unicorn CPU is not an actual i386.
"""
from pathlib import Path
import sys,json,random,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
import pefile
import unicorn
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
BASE=0x80100000;FRAME=0x82001000;STACK=0x82000800
GPRS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,
      UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP,UC_X86_REG_ESP]
PROFILES=[
 dict(name='386-no-CPUID',id=False,ac=False,signature=0,maxleaf=0,admit=True),
 dict(name='486-no-CPUID',id=False,ac=True,signature=0,maxleaf=0,admit=False),
 dict(name='486-CPUID',id=True,ac=True,signature=0x400,maxleaf=1,admit=False),
 dict(name='Pentium-family5',id=True,ac=True,signature=0x500,maxleaf=1,admit=False),
 dict(name='P6-family6',id=True,ac=True,signature=0x600,maxleaf=0x20,admit=False),
 dict(name='family15',id=True,ac=True,signature=0xf00,maxleaf=1,admit=False),
 dict(name='extended-family16',id=True,ac=True,signature=0x100f00,maxleaf=1,admit=False),
 dict(name='extended-family23',id=True,ac=True,signature=0x800f00,maxleaf=1,admit=False),
 dict(name='extended-family270',id=True,ac=True,signature=0xff00f00,maxleaf=1,admit=False),
 dict(name='family6-nonzero-extended-field',id=True,ac=True,signature=0xff00600,maxleaf=1,admit=False),
 dict(name='CPUID-without-leaf1',id=True,ac=True,signature=0,maxleaf=0,admit=False),
 dict(name='CPUID-unknown-family0',id=True,ac=True,signature=0,maxleaf=1,admit=False),
 dict(name='synthetic-CPUID-family3',id=True,ac=False,signature=0x300,maxleaf=1,admit=True),
]

def model_cpu(cpu,profile):
    """Apply CPU feature behavior before each POPFD/CPUID; report CPUID use."""
    calls=[]
    def hook(u,pc,size,data):
        op=bytes(u.mem_read(pc,min(size,2)))
        if op[:1]==b'\x9d':
            esp=u.reg_read(UC_X86_REG_ESP)
            requested=int.from_bytes(u.mem_read(esp,4),'little')
            current=u.reg_read(UC_X86_REG_EFLAGS)
            for bit,supported in [(21,profile['id']),(18,profile['ac'])]:
                if not supported:requested=(requested&~(1<<bit))|(current&(1<<bit))
            u.mem_write(esp,struct.pack('<I',requested))
        if op==b'\x0f\xa2':
            assert profile['id'],'CPUID reached on CPU without CPUID'
            leaf=u.reg_read(UC_X86_REG_EAX);calls.append(leaf)
            assert leaf in [0,1]
            assert leaf!=1 or profile['maxleaf']>=1,'Leaf 1 used without checking maximum leaf'
            u.reg_write(UC_X86_REG_EAX,profile['maxleaf'] if leaf==0 else profile['signature'])
            for reg,value in [(UC_X86_REG_EBX,0x756e6547),(UC_X86_REG_ECX,0x6c65746e),(UC_X86_REG_EDX,0x49656e69)]:u.reg_write(reg,value)
            u.reg_write(UC_X86_REG_EIP,pc+2)
    cpu.hook_add(UC_HOOK_CODE,hook)
    return calls

def trial(m,payload,profile,ntfamily,entry,cs,seed):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(BASE,(len(payload)+4095)&~4095);u.mem_write(BASE,payload)
    u.mem_map(FRAME-4096,8192);u.mem_map(0,4096);u.mem_write(0x138,bytes([ntfamily]))
    rng=random.Random(seed);frame=bytearray(rng.getrandbits(8) for _ in range(0x80))
    struct.pack_into('<I',frame,0x6c,cs);u.mem_write(FRAME,bytes(frame))
    for reg in GPRS:u.reg_write(reg,rng.getrandbits(32))
    u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,STACK)
    flags=2|(rng.getrandbits(12)&0xed5)
    if profile['id'] and seed%2:flags|=1<<21
    if profile['ac'] and seed%3==0:flags|=1<<18
    u.reg_write(UC_X86_REG_EFLAGS,flags);flags=u.reg_read(UC_X86_REG_EFLAGS)
    before=[u.reg_read(reg) for reg in GPRS]
    calls=model_cpu(u,profile)
    if entry=='ud':
        start=m['cpu_guard_ud_rva'];compat=m['vga_dispatch_rva']
        native=m['config']['fallback' if cs==8 else 'fallthrough']
    else:
        start=m['cpu_guard_cow_rva'];compat=m['cow_wrapper_rva'];native=m['cow_native_mm_rva']
    endpoints=[BASE+compat,BASE+native]
    def stop(cpu,pc,size,data):
        if pc in endpoints:cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop);u.emu_start(BASE+start,BASE+len(payload),count=160)
    admit=ntfamily==3 and profile['admit']
    assert u.reg_read(UC_X86_REG_EIP)==endpoints[0 if admit else 1],(m['name'],profile['name'],ntfamily,entry,cs,seed)
    assert [u.reg_read(reg) for reg in GPRS]==before,'General register or stack corruption'
    assert bytes(u.mem_read(FRAME,0x80))==bytes(frame),'Trap frame changed before dispatch'
    if entry=='cow' or admit:assert u.reg_read(UC_X86_REG_EFLAGS)==flags,'Live flags not restored'
    else:
        # Native #UD resumes exactly the overwritten TEST [frame.CS],1.
        expected=(flags&~0x8d5)|(0x44 if cs==8 else 0)
        assert u.reg_read(UC_X86_REG_EFLAGS)==expected,'Original native TEST semantics changed'
    expected_calls=[] if ntfamily!=3 or not profile['id'] else [0,1] if profile['maxleaf']>=1 else [0]
    assert calls==expected_calls,(profile['name'],calls,expected_calls)

def main():
    results=[]
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        m=json.loads((ROOT/'kernel-386-v13'/(name+'.manifest.json')).read_text())
        p=pefile.PE(str(ROOT/'kernel-386-v13'/name));payload=p.get_memory_mapped_image();count=0
        for profile in PROFILES:
            # Correct native NT detection plus stale/incorrect type 3. Native
            # fallback admission must not rely solely on NT's recorded family.
            for ntfamily in [0,3,4,5,6,15]:
                for entry,cs in [('ud',8),('ud',0x1b),('cow',8)]:
                    for seed in range(8):trial(m,payload,profile,ntfamily,entry,cs,seed);count+=1
        result=dict(kernel=name,cases=count,profiles=[x['name'] for x in PROFILES],
                    cpu_models_explicitly_simulated=True,cpuid_absence_and_leaf_limits_verified=True,
                    native_path_and_full_registers_flags_stack_frame_verified=True,passed=True)
        results.append(result);print(name,count,'CPU admission cases passed',flush=True)
    (ROOT/'reports/kernel-386-v13-cpu-tests.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
