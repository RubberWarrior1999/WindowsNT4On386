"""Study-only caller replacements versus the actual KERNEL32 export bytes."""
import json,random,struct
from test_ring3_atomic_family import machine,enter,assemble,CODE,ADDR,STACK,REGS,EDGES
from test_user_atomic_v16 import OUT,ROOT,put,state
import pefile
from unicorn.x86_const import *
def main():
    p=pefile.PE(str(OUT/'user-source/kernel32.dll'));rng=random.Random(386)
    inputs=EDGES+[rng.getrandbits(32) for _ in range(256)];rows=[];end=CODE+0x800
    for name,rva,n,asm,argc in [('InterlockedExchange',0x5138,19,'pop ecx; pop edx; mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax',2),
                               ('InterlockedIncrement',0x5110,17,'pop ecx; lock inc dword ptr [ecx]',1)]:
        original=p.get_data(rva,n);code=assemble(asm);ref=machine(original);u=machine(code);cases=0
        for seed,old in enumerate(inputs):
            for carry in [0,1]:
                values={x:rng.getrandbits(32) for x in REGS};values['esp']=STACK
                flags=2|0x200|((seed*0x357)&0xcd4)|carry
                for cpu in [ref,u]:
                    for x,r in REGS.items():cpu.reg_write(r,values[x])
                    put(cpu,ADDR,old);put(cpu,STACK,end);put(cpu,STACK+4,ADDR);put(cpu,STACK+8,0x87654321)
                ref.emu_start(enter(ref,flags),end,count=60)
                u.reg_write(UC_X86_REG_ESP,STACK+4)
                # Enter at CPL3 with the caller's argument stack, before the
                # eliminated CALL would have pushed its return address.
                if not u.reg_read(UC_X86_REG_CS)&3:
                    start=enter(u,flags)
                    # enter() bootstraps an IRET frame with fixed STACK.
                    frame=STACK-0x8000;u.mem_write(frame+12,struct.pack('<I',STACK+4))
                else:start=enter(u,flags)
                u.emu_start(start,CODE+len(code),count=20)
                a=state(ref);b=state(u)
                if argc==1:a.pop('eax');b.pop('eax');a['flags']&=~1;b['flags']&=~1
                assert a==b,(name,seed,a,b)
                assert bytes(ref.mem_read(ADDR,4))==bytes(u.mem_read(ADDR,4))
                cases+=1
        rows.append({'api':name,'cases':cases,'cpl':3,'iopl':0,'caller_assembly':asm,'caller_bytes':code.hex(),
                     'eax_and_cf_must_be_dead':argc==1,'stack_cleanup_and_actual_volatile_registers_checked':True,'passed':True})
    report={'modules':rows,'cases':sum(x['cases'] for x in rows),'installed_callsite_patches':0,
            'limits':'Generic inline semantic prototypes only. No per-image 386/486 selector, PE placement, full CFG or paging approval for the 198 candidates.', 'passed':True}
    (ROOT/'reports/kernel-386-v16-inline-caller-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report)
if __name__=='__main__':main()
