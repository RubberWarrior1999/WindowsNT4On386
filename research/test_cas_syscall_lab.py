"""Execute actual research helper/gate bytes; no VM or active disk changes."""
from cas_syscall_lab import *
import random
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
from test_static_386_v14 import rebased
from test_cpu_family_v13 import model_cpu,PROFILES
M=json.loads((OUT/'cas-study.json').read_text());K=M['kernel'];P=pefile.PE(str(OUT/'ntoskrnl.exe'))
S=0x72008000;F=0x7200a000;END=0x61000000;THREAD=0x7200c000
CASES=['normal','cross','absent','absent_pde','cow','cross_cow','mm_failure','mm_positive','mm_no_rights','mm_changes_first','low','overflow','probe','supervisor','large','mmio','above_ram','irql']

def machine(base):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
    def mapping(a,n):
        for pg in range(a&~4095,(a+n+4095)&~4095,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def get(a):return int.from_bytes(u.mem_read(a,4),'little')
    b=rebased(P,base);mapping(base,len(b));u.mem_write(base,b)
    for a,n in [(0,4096),(S-4096,0x6000),(END,4096)]:mapping(a,n)
    put(base+0x50c10,0x7fff0000)
    return u,mapping,put,get

def helper(base,case,seed):
    u,mapping,put,get=machine(base);rng=random.Random(seed)
    a=0x21003fff if case in ['cross','cross_cow','mm_changes_first'] else 0x21003040
    if case=='low':a=16
    if case=='overflow':a=0xfffffffe
    if case=='probe':a=0x7fff0000
    pages=sorted({a&~4095,(a+3)&0xfffff000}) if a<0xfffffffc else [a&~4095]
    table=[]
    for i,pg in enumerate(pages):
        mapping(pg,4096);pd=0xc0300000+(pg>>22)*4;pt=0xc0000000+((pg>>10)&0x3ffffc)
        mapping(pd,4);mapping(pt,4);put(pd,0x1100007)
        flags=7
        if case in ['cow','cross_cow','mm_failure','mm_positive','mm_no_rights']:flags=0x205
        if case=='mm_changes_first' and i==1:flags=0x205
        if case=='absent':flags=0
        if case=='absent_pde':put(pd,0)
        if case=='supervisor':flags=3
        if case=='large':put(pd,0x1100087)
        physical=0xa0000 if case=='mmio' else 0x2000000 if case=='above_ram' else 0x1100000+i*4096
        put(pt,physical|flags);table.append((pd,pt,physical))
    old=[0,0xffffffff,0x80000000,0xc0000005,0x7fffffff,rng.getrandbits(32)][seed%6]
    cmp=old if seed%2 else old^0x101;new=rng.getrandbits(32)
    if a<0xfffffffc:put(a,old)
    for off,v in enumerate([END,MAGIC,a,new,cmp]):put(S+off*4,v)
    savedflags=0x202 if seed%2 else 2;put(F+0x70,0x246|seed%2)
    u.reg_write(UC_X86_REG_EBP,F);u.reg_write(UC_X86_REG_ESP,S);u.reg_write(UC_X86_REG_EFLAGS,savedflags)
    saved={r:rng.getrandbits(32) for r in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI]}
    for r,v in saved.items():u.reg_write(r,v)
    if case=='irql':u.mem_write(0x24,b'\x02')
    calls=[];writes=[]
    def hook(cpu,pc,size,data):
        if pc==END:cpu.emu_stop();return
        if pc!=base+K['memory_manager_rva']:return
        sp=cpu.reg_read(UC_X86_REG_ESP);args=[get(sp+4+i*4) for i in range(4)];calls.append(args)
        assert args[0] in [0,1] and args[2:]==[0,0] and args[1] in [a,a+3,(a+3)&0xfffff000]
        assert cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
        status=0xc0000017 if case=='mm_failure' else 0x100 if case=='mm_positive' else 0
        if status<0x80000000 and case!='mm_no_rights':
            for pd,pt,physical in table:
                if pt==0xc0000000+((args[1]>>10)&0x3ffffc):put(pd,0x1100007);put(pt,physical|7)
            if case=='mm_changes_first' and len(calls)==1:put(table[0][1],table[0][2]|0x205)
        cpu.reg_write(UC_X86_REG_EAX,status);cpu.reg_write(UC_X86_REG_ECX,0xeeeeeeee);cpu.reg_write(UC_X86_REG_EDX,0xdddddddd)
        cpu.reg_write(UC_X86_REG_ESP,sp+20);cpu.reg_write(UC_X86_REG_EIP,get(sp))
    def write(cpu,access,address,size,value,data):
        if any(pg<=address<pg+4096 for pg in pages):
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            writes.append(address)
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(base+K['handler_rva'],END+1,count=4000)
    bad=case in ['mm_failure','mm_no_rights','low','overflow','probe','supervisor','large','mmio','above_ram','irql']
    assert u.reg_read(UC_X86_REG_EIP)==END,(case,hex(u.reg_read(UC_X86_REG_EIP)))
    assert bool(get(F+0x70)&1)==bad,(case,calls)
    assert u.reg_read(UC_X86_REG_ESP)==S+20 and u.reg_read(UC_X86_REG_EBP)==F
    assert u.reg_read(UC_X86_REG_EFLAGS)==savedflags
    for r,v in saved.items():assert u.reg_read(r)==v
    if bad:
        assert not writes
        assert u.reg_read(UC_X86_REG_EAX)==(0xc0000017 if case=='mm_failure' else 0xc0000005)
    else:
        assert u.reg_read(UC_X86_REG_EAX)==old and get(a)==(new if old==cmp else old)
        assert writes,'Even unsuccessful CMPXCHG must prepare/write memory'
    if case=='mm_no_rights':assert len(calls)==6
    if case=='mm_changes_first':assert len(calls)==2,'Must revalidate first page after second-page fault'

def gate(base,profile,kind):
    u,mapping,put,get=machine(base);put(0x124,THREAD);u.mem_write(0x138,b'\x03')
    put(THREAD+0x128,F);u.mem_write(THREAD+0x137,b'\x01');put(F+0x6c,0x1b);put(F+0x70,0x202)
    u.mem_write(base+0x4b440,b'\x01')
    tag=MAGIC
    if kind=='public':tag=0
    if kind=='log':tag=LOG
    if kind=='smp':u.mem_write(base+0x4b440,b'\x02')
    if kind=='kernel':u.mem_write(THREAD+0x137,b'\x00')
    if kind=='wrong_frame':put(THREAD+0x128,F+16)
    if kind=='wrong_cs':put(F+0x6c,8)
    if kind=='vm86':put(F+0x70,0x20202)
    if kind=='warm':u.mem_write(base+K['stats_rva']+16,bytes([1 if profile['admit'] else 2]))
    for i,v in enumerate([END,tag,0x21003000,0x11223344,0]):put(S+4*i,v)
    for r in [UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI]:u.reg_write(r,0x11223344+r)
    u.reg_write(UC_X86_REG_ESP,S);u.reg_write(UC_X86_REG_EBP,F);u.reg_write(UC_X86_REG_EFLAGS,0x246)
    regs=[UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP,UC_X86_REG_ESP]
    before=[u.reg_read(r) for r in regs];a0=u.reg_read(UC_X86_REG_EAX);cpu_calls=model_cpu(u,profile)
    ends=[base+K[k] for k in ['handler_rva','logger_rva','qsi_native_rva']]
    u.hook_add(UC_HOOK_CODE,lambda cpu,pc,size,d:cpu.emu_stop() if pc in ends else None)
    u.emu_start(base+K['qsi_entry_rva'],END,count=2000)
    expected=ends[1] if kind=='log' else ends[0] if kind in ['cas','warm'] and profile['admit'] else ends[2]
    assert u.reg_read(UC_X86_REG_EIP)==expected,(profile['name'],kind,hex(u.reg_read(UC_X86_REG_EIP)))
    assert before==[u.reg_read(r) for r in regs] and u.reg_read(UC_X86_REG_EFLAGS)==0x246
    assert u.reg_read(UC_X86_REG_EAX)==(get(0) if expected==ends[2] else a0)
    if kind=='warm':assert not cpu_calls

def main():
    n=g=0
    for base in [0x80100000,0x80500000]:
        for case in CASES:
            for seed in range(24):helper(base,case,seed);n+=1
        for profile in PROFILES:
            for kind in ['cas','public','log','smp','kernel','wrong_frame','wrong_cs','vm86']+(['warm'] if QUIET else []):gate(base,profile,kind);g+=1
    result=dict(passed=True,helper_cases=n,gate_cases=g,two_kernel_bases=True,cpu_profiles=len(PROFILES),paging_is_explicitly_modeled=True,failed_comparison_still_writes=True,active_v19_untouched=True)
    (OUT/'unit-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result)
if __name__=='__main__':main()
