"""Real CPL3/IOPL0 wrapper tests with a modeled syscall boundary."""
from cas_syscall_lab import *
import random
from test_ring3_atomic_family import machine,enter,CODE,ADDR,STACK,subflags
from test_static_386_v14 import rebased,REGS
from test_cpu_family_v13 import PROFILES,model_cpu
from unicorn import UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *
def main():
    m=json.loads((OUT/'cas-study.json').read_text())['user'];p=pefile.PE(str(OUT/'user/kernel32.dll'))
    total=0;errors=0;rng=random.Random(386486)
    for base in [0x76000000,0x77f00000]:
        for profile in PROFILES:
            u=machine(relative(0xe9,CODE,base+0x514c));payload=rebased(p,base)
            u.mem_map(base,(len(payload)+4095)&~4095);u.mem_write(base,payload);u.mem_map(0,4096);u.mem_write(0x138,b'\x03')
            def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
            def get(a):return int.from_bytes(u.mem_read(a,4),'little')
            QSI=CODE+0x100;RAISE=CODE+0x200;END=CODE+0x300
            put(base+m['qsi_iat_rva'],QSI);put(base+m['raise_iat_rva'],RAISE);model_cpu(u,profile)
            calls=[];raised=[];native=[];bad=[False]
            def hook(cpu,pc,size,d):
                if pc==END:cpu.emu_stop();return
                if pc==base+0x5159:native.append(pc);assert not profile['admit']
                if pc==RAISE:raised.append(get(cpu.reg_read(UC_X86_REG_ESP)+4));cpu.emu_stop();return
                if pc!=QSI:return
                assert profile['admit'] and cpu.reg_read(UC_X86_REG_CS)&3==3
                sp=cpu.reg_read(UC_X86_REG_ESP);args=[get(sp+4+i*4) for i in range(4)];calls.append(args)
                assert args[0]==MAGIC and cpu.reg_read(UC_X86_REG_EFLAGS)&1
                old=get(args[1])
                if old==args[3] and not bad[0]:put(args[1],args[2])
                cpu.reg_write(UC_X86_REG_EAX,0xc0000005 if bad[0] else old)
                cpu.reg_write(UC_X86_REG_ECX,0xeeeeeeee);cpu.reg_write(UC_X86_REG_EDX,0xdddddddd)
                cpu.reg_write(UC_X86_REG_EFLAGS,0x203 if bad[0] else 0x202)
                cpu.reg_write(UC_X86_REG_EIP,get(sp));cpu.reg_write(UC_X86_REG_ESP,sp+20)
            def interrupt(cpu,vector,d):raise AssertionError(('Unexpected exception',vector,hex(cpu.reg_read(UC_X86_REG_EIP))))
            u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_INTR,interrupt)
            for seed in range(96):
                old=[0,1,0x80000000,0xc0000005,0xffffffff,rng.getrandbits(32)][seed%6]
                cmp=old if seed%2 else rng.getrandbits(32);new=rng.getrandbits(32);put(ADDR,old)
                values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
                for n,r in REGS.items():u.reg_write(r,values[n])
                for i,v in enumerate([END,ADDR,new,cmp]):put(STACK+4*i,v)
                u.emu_start(enter(u,0x202),END,count=2000)
                assert u.reg_read(UC_X86_REG_CS)&3==3 and not u.reg_read(UC_X86_REG_EFLAGS)&0x3000
                assert u.reg_read(UC_X86_REG_EIP)==END and u.reg_read(UC_X86_REG_ESP)==STACK+16
                assert u.reg_read(UC_X86_REG_EAX)==old and u.reg_read(UC_X86_REG_ECX)==ADDR and u.reg_read(UC_X86_REG_EDX)==new
                assert get(ADDR)==(new if cmp==old else old)
                assert u.reg_read(UC_X86_REG_EFLAGS)&0x8d5==subflags(cmp,old,(cmp-old)&0xffffffff)
                for n in ['ebx','esi','edi','ebp']:assert u.reg_read(REGS[n])==values[n]
                assert u.mem_read(base+m['cache_rva'],1)[0]==(1 if profile['admit'] else 2)
                total+=1
            assert len(calls)==(96 if profile['admit'] else 0) and len(native)==(0 if profile['admit'] else 96)
            if profile['admit']:
                bad[0]=True;put(ADDR,0);put(STACK,END);put(STACK+4,ADDR);put(STACK+8,1);put(STACK+12,0)
                u.reg_write(UC_X86_REG_ESP,STACK);u.emu_start(enter(u,0x202),END,count=2000)
                assert raised==[0xc0000005] and get(ADDR)==0;errors+=1
    report=dict(passed=True,cpl=3,iopl=0,cases=total,error_status_cases=errors,two_user_bases=True,cpu_profiles=13,
                syscall_boundary_modeled=True,full_cmp_flags_verified=True,no_cli_sti_or_ud=True,native_486_cmpxchg_original_address=True)
    (OUT/'user-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report)
if __name__=='__main__':main()
