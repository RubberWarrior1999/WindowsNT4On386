"""Execute the final v16 DLL detours at CPL3: CPU routes, COW, and retries."""
from pathlib import Path
import sys,json,random,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE_PROT,UC_HOOK_MEM_READ_UNMAPPED,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_ALL,UcError
from unicorn.x86_const import *
import test_user_bswap_v14 as basefixture
from test_user_bswap_v14 import STACK,BOOT
from test_ring3_atomic_family import machine,enter,CODE,ADDR,EDGES,REGS
from test_cpu_family_v13 import PROFILES
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=ROOT/'kernel-386-v16';basefixture.OUT=OUT/'user';END=CODE+0x800

def put(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def state(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS)}
def start_user(u,pc,flags,values):
    for n,r in REGS.items():u.reg_write(r,values[n])
    if u.reg_read(UC_X86_REG_CS)&3:
        u.reg_write(UC_X86_REG_EFLAGS,flags);return pc
    u.reg_write(UC_X86_REG_CS,8);u.reg_write(UC_X86_REG_SS,16)
    for r in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_FS,UC_X86_REG_GS]:u.reg_write(r,0x23)
    u.reg_write(UC_X86_REG_ESP,STACK-0x8000)
    u.mem_write(STACK-0x8000,struct.pack('<IIIII',pc,0x1b,flags,values['esp'],0x23));return BOOT

def fixture(m,profile,loadbase):
    u,calls,events=basefixture.fixture(m,profile,loadbase)
    u.mem_map(ADDR&~4095,8192)
    if loadbase!=CODE:u.mem_map(CODE,4096)
    control={'change':None,'changed':False,'op':None,'cow':None,'faults':0,'cache_faults':0,'failure':False}
    def codehook(cpu,pc,size,data):
        op=control['op']
        if control.get('record_fault'):
            control['instruction_context']=cpu.context_save()
            control['instruction_flags']=cpu.reg_read(UC_X86_REG_EFLAGS)
            control['instruction_memory']=bytes(cpu.mem_read(control['dest'],4))
        if op and pc==loadbase+op['compat_atomic_rva'] and control['change'] is not None and not control['changed']:
            put(cpu,control['dest'],control['change']);control['changed']=True
    u.hook_add(UC_HOOK_CODE,codehook)
    def fault(cpu,access,address,size,value,data):
        if control['failure']:return False
        page=address&~4095
        assert page in [ADDR&~4095,(ADDR&~4095)+4096,(loadbase+m['cache_rva'])&~4095]
        if page==(loadbase+m['cache_rva'])&~4095:control['cache_faults']+=1
        else:
            control['faults']+=1
        control['pending_fault_page']=page
        # Unicorn's inline permission retry may retain a pre-fault RMW read.
        # Architectural #PF resumes the complete instruction: stop, restore
        # its pre-instruction context and restart explicitly in the driver.
        return False
    u.hook_add(UC_HOOK_MEM_WRITE_PROT,fault)
    return u,calls,events,control

def trial(m,op,profile,loadbase,u,calls,events,ctl,old,seed,cold=False,change=None,cow=False,cachecow=False,cross=False,fail=False):
    rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values.update(esp=STACK,ecx=ADDR,eax=1)
    flags=2|0x200|((seed*0x357)&0xcd5)
    # Include DF, both initial CF values, and both user IF values (POPF at
    # IOPL0 cannot change IF; both routes must preserve the entered value).
    if seed%3==0:flags|=0x400
    if seed%2:flags&=~0x200
    ctl.update(change=change,changed=False,op=op,cow=9 if cow else None,faults=0,cache_faults=0,failure=fail)
    dest=(ADDR&~4095)+4094 if cross else ADDR
    ctl['dest']=dest
    ctl['record_fault']=cow or cachecow or fail
    ctl['pending_fault_page']=None
    values['ecx']=dest
    u.mem_protect(ADDR&~4095,8192,UC_PROT_ALL)
    u.mem_protect((loadbase+m['cache_rva'])&~4095,4096,UC_PROT_ALL)
    put(u,dest,old);u.mem_write(loadbase+m['cache_rva'],bytes([0 if cold else 1 if profile['admit'] else 2]))
    raw=bytes.fromhex(op['original_bytes']);ref=machine(raw)
    # machine() initially maps only one data page; support a crossing DWORD.
    ref.mem_map((ADDR&~4095)+4096,4096);put(ref,dest,old)
    if m['name']=='kernel32.dll':
        for cpu in [u,ref]:put(cpu,STACK,END);put(cpu,STACK+4,dest);put(cpu,STACK+8,0x12345678)
        stop=END
        refchange={'done':False}
        def before_cas(cpu,pc,size,data):
            # Model an interleaving before the first comparison in either
            # native code copy, including a genuine failed CAS and retry.
            if pc==CODE+11 and change is not None and not refchange['done']:
                put(cpu,dest,change);refchange['done']=True
        ref.hook_add(UC_HOOK_CODE,before_cas)
        def native_mutation(cpu,pc,size,data):
            if pc==loadbase+op['native_rva']+11 and change is not None and not ctl['changed']:
                put(cpu,dest,change);ctl['changed']=True
        h=u.hook_add(UC_HOOK_CODE,native_mutation)
    else:stop=loadbase+op['end_rva'];h=None
    if cow:
        # Mutate at the modeled fault before retry, then compare the resumed
        # RMW with the native reference operating on the resolved private page.
        put(ref,dest,9)
    if cow or fail:u.mem_protect(dest&~4095,4096,UC_PROT_READ)
    if cross and cow:u.mem_protect((dest+3)&~4095,4096,UC_PROT_READ)
    if cachecow:u.mem_protect((loadbase+m['cache_rva'])&~4095,4096,UC_PROT_READ|UC_PROT_EXEC)
    events.update(end=stop,native=0);before=len(calls);beforeinit=events['init']
    begin=start_user(u,loadbase+op['rva'],flags,values)
    if fail:
        try:u.emu_start(begin,stop+1,count=600)
        except UcError:pass
        else:raise AssertionError('Read-only operand unexpectedly accepted')
        assert bytes(u.mem_read(dest,4))==struct.pack('<I',old)
    else:
        for attempt in range(8):
            try:u.emu_start(begin,stop+1,count=600);break
            except UcError:
                page=ctl['pending_fault_page']
                if page is None:raise
                u.context_restore(ctl['instruction_context'])
                u.reg_write(UC_X86_REG_EFLAGS,ctl['instruction_flags'])
                u.mem_protect(page,4096,UC_PROT_ALL)
                u.mem_write(dest,ctl['instruction_memory'])
                if page!=(loadbase+m['cache_rva'])&~4095 and cow:put(u,dest,9)
                ctl['pending_fault_page']=None;begin=u.reg_read(UC_X86_REG_EIP)
        else:raise AssertionError('Fault retry limit exceeded')
        assert u.reg_read(UC_X86_REG_EIP)==stop and u.reg_read(UC_X86_REG_CS)&3==3
        for n,r in REGS.items():ref.reg_write(r,values[n])
        # enter() uses CODE and the same real user segments in a reference CPU.
        rb=enter(ref,flags);ref.emu_start(rb,END if m['name']=='kernel32.dll' else CODE+5,count=60)
        got=state(u);want=state(ref)
        if m['name']=='csrsrv.dll' and profile['admit']:
            got.pop('eax');want.pop('eax');got['flags']&=~1;want['flags']&=~1
        assert got==want,(m['name'],op['rva'],profile['name'],seed,got,want)
        assert bytes(u.mem_read(dest,4))==bytes(ref.mem_read(dest,4)),(m['name'],'memory',cross,cow)
        assert bytes(u.mem_read(loadbase+m['cache_rva'],1))==bytes([1 if profile['admit'] else 2])
        assert events['native']==0 if profile['admit'] else (events['native']>=1 if cow else events['native']==1)
        assert events['init']-beforeinit==(1 if cold else 0)
        assert calls[before:]==(([0,1] if profile['maxleaf']>=1 else [0]) if cold and profile['id'] else [])
        if cow:assert ctl['faults']>=1
        if cachecow:assert ctl['cache_faults']==1
    if h:u.hook_del(h)

def main():
    results=[];total=pages=0;rng=random.Random(386)
    inputs=EDGES+[rng.getrandbits(32) for _ in range(32)]
    for path in sorted((OUT/'user').glob('*.atomic.json')):
        m=json.loads(path.read_text());count=pf=0
        for op in m['operations']:
            for blob in [bytes.fromhex(op['original_bytes'])]:assert blob
            emitted=pefile.PE(str(OUT/'user'/m['name'])).get_data(op['stub_rva'],op['stub_size'])
            assert not any(i.mnemonic in ['cli','sti','int','int3'] for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(emitted,op['stub_rva']))
        for loadbase in [0x50000000,0x51000000]:
            for profile in PROFILES:
                u,calls,events,ctl=fixture(m,profile,loadbase)
                for op in m['operations']:
                    for seed,old in enumerate(inputs):
                        for cold in [True,False]:
                            trial(m,op,profile,loadbase,u,calls,events,ctl,old,seed,cold);count+=1
            for profile in [PROFILES[0],PROFILES[1]]:
                u,calls,events,ctl=fixture(m,profile,loadbase)
                for op in m['operations']:
                    for cold in [True,False]:
                        for cross in [False,True]:
                            trial(m,op,profile,loadbase,u,calls,events,ctl,7,3,cold,cow=True,cachecow=cold,cross=cross);pf+=1
                            trial(m,op,profile,loadbase,u,calls,events,ctl,7,4,cold,fail=True,cross=cross);pf+=1
                    if m['name']=='kernel32.dll':
                        for old in EDGES:
                            for change in [0,0xffffffff]:
                                trial(m,op,profile,loadbase,u,calls,events,ctl,old,2,False,change=change);count+=1
        row={'module':m['name'],'sites':len(m['operations']),'semantic_and_selector_cases':count,
             'protection_cow_cases':pf,'thirteen_cpu_profiles_two_bases':True,'cpl':3,'iopl':0,
             'cold_warm_cache_verified':True,'native_original_bytes_executed':True,
             'limits':'COW modeled by Unicorn protection faults and retry, not a full Windows page-fault handler.', 'passed':True}
        results.append(row);total+=count;pages+=pf;print(row,flush=True)
    report={'modules':results,'semantic_and_selector_cases':total,'protection_cow_cases':pages,'passed':True}
    (ROOT/'reports/kernel-386-v16-user-atomic-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)

if __name__=='__main__':main()
