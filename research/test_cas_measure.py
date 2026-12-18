"""Check the exact guest benchmark at CPL3 with modeled API/clock boundaries."""
from measure_cas_v20 import *
from test_ring3_atomic_family import machine,enter,CODE,STACK
from test_static_386_v14 import rebased
from kernel_386_v14 import relative
from unicorn import UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *
def main():
    m=json.loads((BENCH/'benchmark.json').read_text());p=pefile.PE(str(BENCH/'winlogon.exe'));base=p.OPTIONAL_HEADER.ImageBase
    u=machine(relative(0xe9,CODE,base+m['entry_rva']));payload=rebased(p,base);u.mem_map(base,(len(payload)+4095)&~4095);u.mem_write(base,payload)
    u.mem_map(0x77f05000,4096);calls=[0];clock=[0];END=base+m['original_entry_rva']
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def get(a):return int.from_bytes(u.mem_read(a,4),'little')
    def hook(cpu,pc,size,d):
        if pc==END:cpu.emu_stop();return
        if pc!=0x77f0514c:return
        assert cpu.reg_read(UC_X86_REG_CS)&3==3
        sp=cpu.reg_read(UC_X86_REG_ESP);addr,new,expected=[get(sp+4+i*4) for i in range(3)];old=get(addr)
        assert new==1 and expected in [0,2] and old==0
        if old==expected:put(addr,new)
        calls[0]+=1;cpu.reg_write(UC_X86_REG_EAX,old);cpu.reg_write(UC_X86_REG_ECX,addr);cpu.reg_write(UC_X86_REG_EDX,new)
        cpu.reg_write(UC_X86_REG_ESP,sp+16);cpu.reg_write(UC_X86_REG_EIP,get(sp))
    def intr(cpu,vector,d):
        assert vector==0x2e;service=cpu.reg_read(UC_X86_REG_EAX);sp=cpu.reg_read(UC_X86_REG_EDX)
        if service==m['syscall_ids']['NtQueryPerformanceCounter']:
            clock[0]+=1000;put(get(sp),clock[0]);put(get(sp)+4,0)
            if get(sp+4):put(get(sp+4),1193182);put(get(sp+4)+4,0)
        else:assert service==m['syscall_ids']['NtLockVirtualMemory']
        cpu.reg_write(UC_X86_REG_EAX,0)
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_INTR,intr);u.emu_start(enter(u,0x202),END+1,count=10000000)
    state=base+m['state_rva'];assert get(state)==0x20bed00d and get(state+8)==REPS*2 and get(state+0x10)==0
    assert calls[0]==N*REPS*2+WARM*2
    for i in range(REPS*2):
        r=[get(state+0x100+i*32+j*4) for j in range(8)];case=(i^(i>>1))&1
        assert r==[i,case,N,1000,0,0,0 if case else 1,case*2],r
    result=dict(passed=True,benchmark_sha256=m['output_sha256'],cpl=3,modeled_api_calls=calls[0],all_16_records_verified=True,
                clock_and_api_modeled=True,production_kernels_not_modified=True)
    (BENCH/'control-flow-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result)
if __name__=='__main__':main()
