from cas_syscall_lab import *
from test_static_386_v14 import rebased
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *
def main():
    m=json.loads((OUT/'cas-study.json').read_text());bm=json.loads((OUT/'benchmark.json').read_text());p=pefile.PE(str(OUT/'user/winlogon.exe'))
    base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32);b=rebased(p,base);u.mem_map(base,(len(b)+4095)&~4095);u.mem_write(base,b)
    for a,n in [(0,4096),(0x72000000,0x20000),(0x71000000,8192),(0x77f00000,0x60000)]:u.mem_map(a,n)
    u.mem_write(0x77f00000+m['user']['cache_rva'],b'\x01');u.reg_write(UC_X86_REG_ESP,0x72010000)
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def get(a):return int.from_bytes(u.mem_read(a,4),'little')
    calls=[];logs={};clock=[0]
    def hook(cpu,pc,size,d):
        if pc==base+bm['original_entry_rva']:cpu.emu_stop();return
        if pc not in [0x77f0514c,0x77f00000+m['user']['native_gateway_rva']]:return
        sp=cpu.reg_read(UC_X86_REG_ESP);a,new,cmp=[get(sp+4+i*4) for i in range(3)];old=get(a)
        if old==cmp:put(a,new)
        calls.append(pc);cpu.reg_write(UC_X86_REG_EAX,old);cpu.reg_write(UC_X86_REG_ESP,sp+16);cpu.reg_write(UC_X86_REG_EIP,get(sp))
    def intr(cpu,vector,d):
        assert vector==0x2e;service=cpu.reg_read(UC_X86_REG_EAX);sp=cpu.reg_read(UC_X86_REG_EDX);args=[get(sp+i*4) for i in range(6)]
        cpu.reg_write(UC_X86_REG_EAX,0)
        if service==0x76:
            clock[0]+=100;put(args[0],clock[0]);put(args[0]+4,0)
            if args[1]:put(args[1],1193182);put(args[1]+4,0)
        elif service==0x0a:put(args[1],0x71000000)
        elif service==0x7c:
            if LOG<=args[0]<=LOG+7:logs[args[0]-LOG]=args[1:3]
            elif args[0]==0:put(args[3],44)
            else:
                assert args[0]==MAGIC and args[1]==0
                cpu.reg_write(UC_X86_REG_EAX,0xc0000005);cpu.reg_write(UC_X86_REG_EFLAGS,cpu.reg_read(UC_X86_REG_EFLAGS)|1)
        else:raise AssertionError(service)
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_INTR,intr);u.emu_start(base+bm['entry_rva'],base+bm['original_entry_rva']+1,count=3000000)
    assert u.reg_read(UC_X86_REG_EIP)==base+bm['original_entry_rva'],(hex(u.reg_read(UC_X86_REG_EIP)),len(calls),logs)
    n=bm['iterations_per_phase'];assert len(calls)==4*n+65 and logs[6]==[0,44] and logs[7]==[0xcace600d,n],logs
    print('Benchmark control flow passed',len(calls),'modeled CAS calls',logs)
if __name__=='__main__':main()
