"""Execute actual fast gate bytes and verify pristine fallback handoff."""
from cas_fast_v20 import *
from test_static_386_v14 import rebased
from test_cpu_family_v13 import PROFILES,model_cpu
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
import random
S=0x72008000;F=0x7200a000;THREAD=0x7200c000;END=0x61000000
REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP,UC_X86_REG_ESP]
CASES=['rw','unaligned','last_aligned','near_end','cross','cross1','cross2','dirty_rw','ram_first','hole_end','first_user','absent','absent_pde','cow','readonly_pde','supervisor','supervisor_pde','large','mmio','above_ram','low_ram','ram_end','low','overflow','probe','irql','smp','kernel','wrong_frame','wrong_cs','vm86','public']
def main():
    m=json.loads((STUDY/'cas.json').read_text());k=m['kernel'];p=pefile.PE(str(STUDY/'ntoskrnl.exe'));old=pefile.PE(str(RELEASE/'ntoskrnl.exe'));rng=random.Random(38620);total=fast=slow=native=0
    # Existing full paging/error implementation and RF repair are identical.
    for key,sizekey in [('handler_rva','handler_size'),('gate_rva','gate_size'),('rf_fix_rva','rf_fix_size')]:assert p.get_data(k[key],k[sizekey])==old.get_data(k[key],k[sizekey])
    assert (STUDY/'user/kernel32.dll').read_bytes()==(RELEASE/'user/kernel32.dll').read_bytes()
    for base in [0x80100000,0x80500000]:
      payload=rebased(p,base)
      for profile in PROFILES:
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
        def mapping(a,n):
            for pg in range(a&~4095,(a+n+4095)&~4095,4096):
                if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
        def get(a):return int.from_bytes(u.mem_read(a,4),'little')
        mapping(base,len(payload));u.mem_write(base,payload)
        for a,n in [(0,4096),(S-4096,0x6000),(END,4096),(0x21003000,8192)]:mapping(a,n)
        model_cpu(u,profile);state={};reads=[];writes=[]
        def hook(cpu,pc,size,d):
            if pc in [END,base+k['gate_rva'],base+0x588c2]:cpu.emu_stop()
        def mem(cpu,access,address,size,value,d):
            if state['address']<=address<state['address']+4:
                assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
                (reads if access==16 else writes).append(address)
        u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)
        for case in CASES:
          for seed in range(16):
            address=0x21003fff if case=='cross' else 16 if case=='low' else 0xfffffffe if case=='overflow' else 0x7fff0000 if case=='probe' else 0x21003040
            address={'unaligned':0x21003041,'last_aligned':0x21003ffc,'near_end':0x21003ffb,'cross1':0x21003ffd,'cross2':0x21003ffe,'first_user':0x10000}.get(case,address)
            oldword=[0,1,0xffffffff,0x80000000,0xc0000005,0x7fffffff,rng.getrandbits(32)][seed%7];cmp=oldword if seed%2 else oldword^1;new=rng.getrandbits(32)
            mapping(address,4 if address<0xfffffffc else 1)
            if address<0xfffffffc:put(address,oldword)
            pd=0xc0300000+(address>>22)*4;pt=0xc0000000+((address>>10)&0x3ffffc);mapping(pd,4);mapping(pt,4)
            pde=0x1100007;pte=0x1100007
            if case=='absent':pte=0
            if case=='absent_pde':pde=0
            if case=='cow':pte=0x1100205
            if case=='readonly_pde':pde=0x1100005
            if case=='supervisor':pte=0x1100003
            if case=='supervisor_pde':pde=0x1100003
            if case=='large':pde=0x1100087
            if case=='mmio':pte=0xa0007
            if case=='above_ram':pte=0x2000007
            if case=='low_ram':pte=0x9f007
            if case=='ram_end':pte=0x1fff007
            if case=='ram_first':pte=0x100007
            if case=='hole_end':pte=0xff007
            if case=='dirty_rw':pte=0x1100067;pde=0x1100027
            put(pd,pde);put(pt,pte);put(base+0x50c10,0x7fff0000)
            put(0x124,THREAD);u.mem_write(0x138,b'\x03');u.mem_write(0x24,b'\x02' if case=='irql' else b'\x00')
            u.mem_write(THREAD+0x137,b'\x00' if case=='kernel' else b'\x01');put(THREAD+0x128,F+16 if case=='wrong_frame' else F)
            put(F+0x6c,8 if case=='wrong_cs' else 0x1b);trapflags=0x20203 if case=='vm86' else 0x247;put(F+0x70,trapflags)
            u.mem_write(base+0x4b440,b'\x02' if case=='smp' else b'\x01');u.mem_write(base+k['stats_rva']+16,bytes([0 if seed%4==0 else 1 if profile['admit'] else 2]))
            for i,v in enumerate([END,0 if case=='public' else MAGIC,address,new,cmp]):put(S+i*4,v)
            values={r:rng.getrandbits(32) for r in REGS};values[UC_X86_REG_EBP]=F;values[UC_X86_REG_ESP]=S
            for r,v in values.items():u.reg_write(r,v)
            flags=0x246 if seed%2==0 else 0x46;u.reg_write(UC_X86_REG_EFLAGS,flags);state['address']=address;reads.clear();writes.clear()
            u.emu_start(base+0x588bc,END+1,count=500)
            accepted=profile['admit'] and case not in ['public','smp','kernel','wrong_frame','wrong_cs','vm86']
            eligible=accepted and case in ['rw','low_ram','ram_end','unaligned','last_aligned','near_end','dirty_rw','ram_first','first_user']
            stop=u.reg_read(UC_X86_REG_EIP)
            if eligible:
                assert stop==END and u.reg_read(UC_X86_REG_EAX)==oldword and get(address)==(new if oldword==cmp else oldword)
                assert u.reg_read(UC_X86_REG_ESP)==S+20 and get(F+0x70)==trapflags&~1
                for r in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]:assert u.reg_read(r)==values[r]
                assert reads and writes;fast+=1
            else:
                assert stop==base+(k['gate_rva'] if accepted else 0x588c2),(profile['name'],case,hex(stop))
                for r in REGS:assert u.reg_read(r)==(get(0) if r==UC_X86_REG_EAX and not accepted else values[r]),(profile['name'],case,r)
                assert get(F+0x70)==trapflags and not reads and not writes
                if accepted:slow+=1
                else:native+=1
            assert u.reg_read(UC_X86_REG_EFLAGS)==flags;total+=1
    report=dict(passed=True,cases=total,fast_cases=fast,pristine_slow_handoffs=slow,native_handoffs=native,kernel_bases=2,cpu_profiles=13,
                unchanged_full_helper_and_rf_fix=True,unchanged_kernel32_and_486_path=True,failed_comparison_still_writes=True,
                kernel_sha256=sha((STUDY/'ntoskrnl.exe').read_bytes()))
    (STUDY/'unit-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report)
if __name__=='__main__':main()
