"""Final DLL caller detours: CPL3 equivalence, all CPU routes and fault restarts."""
from pathlib import Path
import sys,json,struct,random,gc
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE_PROT,UC_HOOK_MEM_READ_UNMAPPED,UC_HOOK_MEM_WRITE_UNMAPPED,UC_PROT_ALL,UC_PROT_READ,UC_PROT_EXEC,UcError
from unicorn.x86_const import *
from test_static_386_v14 import rebased,REGS
from test_cpu_family_v13 import PROFILES,model_cpu
from test_ring3_atomic_family import descriptor,EDGES
OUT=ROOT/'kernel-386-v17';STACK=0x72010000;DATA=0x71000000;BOOT=0x61000000;GDT=BOOT+4096
REF=0x65000000;SLOT=0x68000000;API=0x69000000
API_BYTES=pefile.PE(str(ROOT/'kernel-386-v16/user/kernel32.dll')).get_data(0x5110,17)
assert API_BYTES.hex()=='8b4c2404b801000000900fc10140c20400'
def put(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def state(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS)}
def enter(u,pc,flags,values):
    for n,r in REGS.items():u.reg_write(r,values[n])
    if u.reg_read(UC_X86_REG_CS)&3:u.reg_write(UC_X86_REG_EFLAGS,flags);return pc
    u.reg_write(UC_X86_REG_CS,8);u.reg_write(UC_X86_REG_SS,16)
    for r in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_FS,UC_X86_REG_GS]:u.reg_write(r,0x23)
    u.reg_write(UC_X86_REG_ESP,STACK-0x8000);u.mem_write(STACK-0x8000,struct.pack('<IIIII',pc,0x1b,flags,STACK,0x23));return BOOT
def cpu():
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    for a,n in [(BOOT,8192),(DATA,8192),(STACK-0x10000,0x20000),(REF,4096),(SLOT,4096),(API,4096)]:u.mem_map(a,n)
    u.mem_write(GDT,bytes(8)+descriptor(0x9a)+descriptor(0x92)+descriptor(0xfa)+descriptor(0xf2));u.mem_write(BOOT,b'\xcf')
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,39,0));u.reg_write(UC_X86_REG_CR0,u.reg_read(UC_X86_REG_CR0)|0x40000)
    u.mem_write(API,API_BYTES)
    u.mem_write(REF,b'\xff\x15'+struct.pack('<I',SLOT));put(u,SLOT,API)
    return u

class Fixture:
    def __init__(self,m,p,profile,base,payload):
        self.m=m;self.profile=profile;self.base=base;self.u=cpu();self.ref=cpu()
        u=self.u;u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,payload)
        for op in m['operations']:put(u,base+op['iat_rva'],API)
        self.calls=model_cpu(u,profile);self.events={'end':0,'native':0,'init':0,'pending':None,'mode':None}
        native={base+x['native_rva'] for x in m['operations']}
        def hook(cpu,pc,n,data):
            e=self.events
            if pc==e['end']:cpu.emu_stop();return
            if pc==base+m['initializer_rva']:e['init']+=1
            if pc in native:e['native']+=1;assert not profile['admit'],'Native CALL reached on 386'
            if pc==API:assert not profile['admit'],'386 entered the XADD API'
            if e['mode']:
                e['context']=cpu.context_save();e['flags']=cpu.reg_read(UC_X86_REG_EFLAGS)
                try:e['memory']=bytes(cpu.mem_read(e['dest'],4))
                except UcError:e['memory']=None
        u.hook_add(UC_HOOK_CODE,hook)
        def fault(cpu,access,address,n,value,data):
            e=self.events
            if e['mode'] in ['readonly','unmapped']:e['faults']+=1;return False
            page=address&~4095;assert e['mode']=='cow'
            assert page in [DATA,DATA+4096,(base+m['cache_rva'])&~4095]
            e['faults']+=1;e['pending']=page;return False
        u.hook_add(UC_HOOK_MEM_WRITE_PROT|UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED,fault)
        def stopref(cpu,pc,n,data):
            if pc==REF+6:cpu.emu_stop()
        self.ref.hook_add(UC_HOOK_CODE,stopref)
    def trial(self,op,old,seed,cold,mode=None,cross=False):
        u=self.u;ref=self.ref;m=self.m;e=self.events;base=self.base
        rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
        flags=2|((seed*0x357)&0xcd5)|(0x200 if seed%2 else 0)
        dest=DATA+4094 if cross else DATA+256;cachepage=(base+m['cache_rva'])&~4095
        # Every previous failed test leaves the fixture reusable.
        if e.get('unmapped'):u.mem_map(DATA,4096);e['unmapped']=False
        u.mem_protect(DATA,8192,UC_PROT_ALL);u.mem_protect(cachepage,4096,UC_PROT_ALL)
        put(u,dest,old);put(ref,dest,9 if mode=='cow' else old);put(u,STACK,dest);put(ref,STACK,dest)
        u.mem_write(base+m['cache_rva'],bytes([0 if cold else 1 if self.profile['admit'] else 2]))
        e.update(end=base+op['end_rva'],native=0,mode=mode,dest=dest,pending=None,faults=0)
        beforecalls=len(self.calls);beforeinit=e['init']
        if mode=='cow':
            u.mem_protect(DATA,8192,UC_PROT_READ)
            if cold:u.mem_protect(cachepage,4096,UC_PROT_READ|UC_PROT_EXEC)
        elif mode=='readonly':u.mem_protect(DATA,8192,UC_PROT_READ)
        elif mode=='unmapped':u.mem_unmap(DATA,4096);e['unmapped']=True
        begin=enter(u,base+op['rva'],flags,values)
        failed=False
        for attempt in range(8):
            try:u.emu_start(begin,e['end']+1,count=600);break
            except UcError:
                if mode in ['readonly','unmapped']:failed=True;break
                page=e['pending']
                if mode!='cow' or page is None:raise
                u.context_restore(e['context']);u.reg_write(UC_X86_REG_EFLAGS,e['flags']);u.mem_protect(page,4096,UC_PROT_ALL)
                if e['memory'] is not None:u.mem_write(dest,e['memory'])
                if page!=cachepage:put(u,dest,9)
                e['pending']=None;begin=u.reg_read(UC_X86_REG_EIP)
        else:raise AssertionError('Fault retry bound')
        if mode in ['readonly','unmapped']:
            assert failed and e['faults']>=1
            if mode=='readonly':assert bytes(u.mem_read(dest,4))==struct.pack('<I',old)
            return
        assert not failed and u.reg_read(UC_X86_REG_EIP)==e['end']
        assert u.reg_read(UC_X86_REG_CS)&3==3 and not u.reg_read(UC_X86_REG_EFLAGS)&0x3000
        rb=enter(ref,REF,flags,values);ref.emu_start(rb,REF+7,count=60)
        a=state(u);b=state(ref)
        if self.profile['admit']:a.pop('eax');b.pop('eax');a['flags']&=~1;b['flags']&=~1
        assert a==b,(m['name'],op['rva'],self.profile['name'],old,cold,mode,cross,a,b)
        assert bytes(u.mem_read(dest,4))==bytes(ref.mem_read(dest,4))
        assert e['native']==0 if self.profile['admit'] else e['native']>=1
        assert bytes(u.mem_read(base+m['cache_rva'],1))==bytes([1 if self.profile['admit'] else 2])
        assert e['init']-beforeinit==(1 if cold else 0)
        assert self.calls[beforecalls:]==(([0,1] if self.profile['maxleaf']>=1 else [0]) if cold and self.profile['id'] else [])
        if mode=='cow':assert e['faults']>=1

def main():
    rng=random.Random(386);inputs=EDGES+[rng.getrandbits(32) for _ in range(16)];rows=[]
    for path in sorted((OUT/'user').glob('*.increment.json')):
        m=json.loads(path.read_text());p=pefile.PE(str(OUT/'user'/m['name']));semantic=selection=paging=0
        for base in [0x40000000,0x50000000]:
            payload=rebased(p,base)
            for profile in [PROFILES[0],PROFILES[1]]:
                f=Fixture(m,p,profile,base,payload)
                for op in m['operations']:
                    for seed,old in enumerate(inputs):
                        for cold in [True,False]:f.trial(op,old,seed,cold);semantic+=1
                    for cold in [True,False]:
                        for cross in [False,True]:
                            for mode in ['cow','readonly','unmapped']:
                                f.trial(op,7,3,cold,mode,cross);paging+=1
                del f;gc.collect()
            for profile in PROFILES:
                f=Fixture(m,p,profile,base,payload)
                for cold in [True,False]:f.trial(m['operations'][0],0xffffffff,5,cold);selection+=1
                del f;gc.collect()
        row={'module':m['name'],'unique_sites':len(m['operations']),'semantic_cases':semantic,'cpu_selector_cases':selection,
             'protection_cases':paging,'two_load_bases':True,'thirteen_CPU_models':True,'cpl':3,'iopl':0,
             'native_IAT_CALL_and_original_API_executed':True,'cold_warm_cache_verified':True,'passed':True}
        rows.append(row);print(row,flush=True)
        (ROOT/'reports/kernel-386-v17-increment-tests-progress.json').write_text(json.dumps(rows,indent=2)+'\n')
    result={'modules':rows,'unique_sites':sum(x['unique_sites'] for x in rows),
            **{k:sum(x[k] for x in rows) for k in ['semantic_cases','cpu_selector_cases','protection_cases']},
            'limits':'Unicorn executes the final rebased DLL code at CPL3. CPU ID/AC/CPUID and protection-fault restart/COW resolution are modeled; this does not execute the full Windows page-fault handler or prove every site is exercised by boot.', 'passed':True}
    (ROOT/'reports/kernel-386-v17-increment-tests.json').write_text(json.dumps(result,indent=2)+'\n');print({k:v for k,v in result.items() if k!='modules'})
if __name__=='__main__':main()
