"""Final helper bytes and full CPL3 success/error context contracts."""
from kernel_cas_v20 import *
import test_cas_syscall_lab as kt
from test_ring3_atomic_family import machine,enter,CODE,ADDR,STACK,subflags
from test_static_386_v14 import rebased,REGS
from test_cpu_family_v13 import PROFILES,model_cpu
from unicorn import UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *
import random
def user_tests(m,native_rva=0x5159):
    p=pefile.PE(str(OUT/'user/kernel32.dll'));rng=random.Random(20);total=err=0
    for base in [0x76000000,0x77f00000]:
        for profile in PROFILES:
            u=machine(relative(0xe9,CODE,base+0x514c));payload=rebased(p,base);u.mem_map(base,(len(payload)+4095)&~4095);u.mem_write(base,payload)
            u.mem_map(0,4096);u.mem_write(0x138,b'\x03');model_cpu(u,profile)
            def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
            def get(a):return int.from_bytes(u.mem_read(a,4),'little')
            QSI=CODE+0x100;END=CODE+0x300;put(base+m['qsi_iat_rva'],QSI)
            bad=[False];status=[0xc0000005];raises=[];current={};native=[]
            def hook(cpu,pc,size,d):
                if pc==END:cpu.emu_stop();return
                if pc==base+native_rva:native.append(pc);assert not profile['admit']
                if pc!=QSI:return
                assert profile['admit'];sp=cpu.reg_read(UC_X86_REG_ESP);tag,a,new,cmp=[get(sp+4+i*4) for i in range(4)];assert tag==MAGIC
                old=get(a)
                if old==cmp and not bad[0]:put(a,new)
                cpu.reg_write(UC_X86_REG_EAX,status[0] if bad[0] else old)
                if bad[0]:cpu.reg_write(UC_X86_REG_EDI,a)
                cpu.reg_write(UC_X86_REG_ECX,0xeeeeeeee);cpu.reg_write(UC_X86_REG_EDX,0xdddddddd)
                cpu.reg_write(UC_X86_REG_EFLAGS,0x243 if bad[0] else 0x202);cpu.reg_write(UC_X86_REG_EIP,get(sp));cpu.reg_write(UC_X86_REG_ESP,sp+20)
            def intr(cpu,vector,d):
                assert vector==0x2e and cpu.reg_read(UC_X86_REG_EAX)==0x84
                sp=cpu.reg_read(UC_X86_REG_EDX);record,ctx,first=[get(sp+i*4) for i in range(3)];assert first==1
                direct=status[0] in [0xc0000005,0x80000001,0xc00000fd]
                assert [get(record+i*4) for i in range(7)]==[status[0] if direct else 0xc0000006,0,0,base+0x5159,2 if direct else 3,1,ADDR]
                if not direct:assert get(record+0x1c)==status[0]
                assert get(ctx)==0x40010007
                for n,off in [('eax',0xb0),('ecx',0xac),('edx',0xa8),('ebx',0xa4),('esi',0xa0),('edi',0x9c),('ebp',0xb4),('esp',0xc4)]:
                    expected=dict(current,eax=0,ecx=ADDR,edx=1,esp=STACK)[n];assert get(ctx+off)==expected,(n,hex(get(ctx+off)),hex(expected))
                assert get(ctx+0xb8)==base+0x5159 and get(ctx+0xc0)==0x10246
                assert get(ctx+0xbc)==0x1b and get(ctx+0xc8)==0x23
                raises.append(record);cpu.emu_stop()
            u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_INTR,intr)
            for seed in range(96):
                old=[0,1,0x80000000,0xc0000005,0xffffffff,rng.getrandbits(32)][seed%6];cmp=old if seed%2 else rng.getrandbits(32);new=rng.getrandbits(32)
                current={n:rng.getrandbits(32) for n in REGS};current['esp']=STACK
                for n,r in REGS.items():u.reg_write(r,current[n])
                put(ADDR,old)
                for i,v in enumerate([END,ADDR,new,cmp]):put(STACK+i*4,v)
                u.emu_start(enter(u,0x246),END,count=2000)
                assert u.reg_read(UC_X86_REG_EIP)==END and u.reg_read(UC_X86_REG_ESP)==STACK+16
                assert u.reg_read(UC_X86_REG_EAX)==old and get(ADDR)==(new if cmp==old else old)
                assert u.reg_read(UC_X86_REG_EFLAGS)&0x8d5==subflags(cmp,old,(cmp-old)&0xffffffff)
                for n in ['ebx','esi','edi','ebp']:assert u.reg_read(REGS[n])==current[n]
                total+=1
            if profile['admit']:
                bad[0]=True
                for error in [0xc0000005,0x80000001,0xc00000fd,0xc0000017,0xc0000185]:
                    status[0]=error
                    for n,r in REGS.items():u.reg_write(r,current[n])
                    for i,v in enumerate([END,ADDR,1,0]):put(STACK+i*4,v)
                    u.emu_start(enter(u,0x246),END,count=2000);err+=1
                assert len(raises)==5
    return total,err
def main():
    m=json.loads((OUT/'cas.json').read_text());kt.K=m['kernel'];kt.M=m;kt.P=pefile.PE(str(OUT/'ntoskrnl.exe'));kt.OUT=OUT
    n=g=0
    for base in ([] if '--rf-only' in sys.argv else [0x80100000,0x80500000]):
        for case in kt.CASES:
            for seed in range(24):kt.helper(base,case,seed);n+=1
        for profile in PROFILES:
            for kind in ['cas','public','smp','kernel','wrong_frame','wrong_cs','vm86','warm']:kt.gate(base,profile,kind);g+=1
    rf=0
    for base in [0x80100000,0x80500000]:
        for mode in ['valid','no_marker','other_pc','other_record_pc','native_cpu','uninitialized','kernel_cs']:
            cpu,mapping,put,get=kt.machine(base);f=kt.F;ctx=f+0x200;er=f+0x400;tf=f+0x600
            put(f+12,ctx);put(f+8,er);put(f+20,tf);put(f+24,1);put(f-0x19,1)
            put(ctx,0x10007 if mode=='no_marker' else 0x40010007);put(ctx+0xb8,0x77f05150 if mode=='other_pc' else 0x77f05159)
            put(er+12,0x77f05150 if mode=='other_record_pc' else 0x77f05159);put(tf+0x6c,8 if mode=='kernel_cs' else 0x1b);put(tf+0x70,0x246)
            cpu.mem_write(base+m['kernel']['stats_rva']+16,bytes([2 if mode=='native_cpu' else 0 if mode=='uninitialized' else 1]))
            cpu.reg_write(UC_X86_REG_EBP,f);cpu.reg_write(UC_X86_REG_ESP,kt.S);cpu.reg_write(UC_X86_REG_EFLAGS,0x246)
            cpu.reg_write(UC_X86_REG_EAX,0x12345678);cpu.reg_write(UC_X86_REG_ECX,0x98765432)
            end=base+0x1c686;cpu.hook_add(UC_HOOK_CODE,lambda u,pc,size,d:u.emu_stop() if pc==end else None)
            cpu.emu_start(base+0x1c680,end+1,count=100)
            assert get(tf+0x70)==(0x10246 if mode=='valid' else 0x246)
            assert cpu.reg_read(UC_X86_REG_ESP)==kt.S-8 and get(kt.S-8)==1 and get(kt.S-4)==1
            assert cpu.reg_read(UC_X86_REG_EFLAGS)==0x246 and cpu.reg_read(UC_X86_REG_EAX)==0x12345678 and cpu.reg_read(UC_X86_REG_ECX)==0x98765432
            rf+=1
    u,e=(0,0) if '--rf-only' in sys.argv else user_tests(m['user']);report=dict(passed=True,helper_cases=n,gate_cases=g,cpl3_cases=u,full_error_context_cases=e,rf_context_fix_cases=rf,private_logger_disabled=True)
    if '--rf-only' in sys.argv:
        previous=json.loads((OUT/'cas-tests.json').read_text());previous.update(rf_context_fix_cases=rf);report=previous
    (OUT/'cas-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report)
if __name__=='__main__':main()
