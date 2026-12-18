"""Execute final v15 PE detours, native loops, full AFD and COW interleavings."""
from pathlib import Path
import json,random,struct,hashlib
import test_static_386_v14 as base
from test_static_386_v14 import Fixture,REGS,STACK,REFCODE,put
from test_cpu_family_v13 import PROFILES
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15';base.OUT=OUT
EDGES=[0,1,0x7fff,0x8000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
END=REFCODE+0x800

def pages(f,addr,cow=False):
    entries=[]
    for page in sorted({addr&~4095,(addr+3)&~4095}):
        f.map(page,4096);f.mapref(page,4096)
        pd=0xc0300000+(page>>22)*4;pt=0xc0000000+((page>>10)&0x3ffffc)
        f.map(pd,4);f.map(pt,4);put(f.u,pd,0x1100007);put(f.u,pt,0x1100201 if cow else 0x1100003)
        entries.append((page,pd,pt))
    f.u.mem_write(0x138,bytes([3 if f.profile['admit'] else 4]))
    f.u.mem_write(f.kbase+f.ex['KeNumberProcessors'],b'\x01');put(f.u,f.kbase+f.ex['MmUserProbeAddress'],0x7fff0000)
    return entries

def state(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS)}

def loop_trial(f,item,seed,equal,interrupts):
    addr=0x81003040;pages(f,addr);rng=random.Random(seed)
    values={n:rng.getrandbits(32) for n in REGS};values.update(esp=STACK,ecx=addr,edx=EDGES[(seed+3)%8],eax=EDGES[seed] if equal else EDGES[seed]^0x87654321)
    flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
    old=EDGES[seed];raw=f.original.get_data(item['rva'],5);assert raw[-2:]==b'\x75\xfb'
    for cpu in [f.u,f.ref]:
        for n,r in REGS.items():cpu.reg_write(r,values[n])
        cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,addr,old)
    f.ref.mem_write(REFCODE,raw);f.ref.emu_start(REFCODE,REFCODE+5,count=20)
    f.hit_native=0;f.stop_at=f.base+item['rva']+5
    f.u.emu_start(f.base+item['rva'],f.stop_at+1,count=3000)
    assert f.u.reg_read(UC_X86_REG_EIP)==f.stop_at
    assert state(f.u)==state(f.ref),(f.name,hex(item['rva']),f.profile['name'],seed,equal,interrupts,state(f.u),state(f.ref))
    assert bytes(f.u.mem_read(addr,4))==bytes(f.ref.mem_read(addr,4))
    assert f.hit_native==(0 if f.profile['admit'] else 1 if equal else 2)

def afd_fixture(profile,basecase):
    f=Fixture('afd.sys',profile,basecase,allow_paging=True);f.mapref(STACK-0x10000,0x20000);f.map(END,1)
    f.special=next(x for x in f.meta['operations'] if x.get('optimization')=='afd_guarded_increment')
    raw=f.original.get_data(0x2c0,62);f.ref.mem_write(REFCODE,raw)
    return f

def afd_trial(f,old,seed,interrupts,mode='resident',cross=False,changed=None):
    addr=0x81003fff if cross else 0x81003040;entries=pages(f,addr,cow=mode!='resident')
    rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
    flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
    for cpu in [f.u,f.ref]:
        for n,r in REGS.items():cpu.reg_write(r,values[n])
        cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,STACK,END);put(cpu,STACK+4,addr-4);put(cpu,addr,old)
    prepares=[];mm=[];raised=[];incs=[];reference_changed=False
    def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
    def hook(cpu,pc,size,data):
        if pc==f.base+f.special['compat_initial_read_rva']:assert bool(cpu.reg_read(UC_X86_REG_EFLAGS)&0x200)==interrupts
        if pc==f.base+f.special['compat_lock_inc_rva']:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;incs.append(True)
        if pc==f.kbase+f.kmeta['helpers']['I386StaticPrepareWrite']:
            sp=cpu.reg_read(UC_X86_REG_ESP);args=[get(cpu,sp+4+4*i) for i in range(4)];prepares.append(args)
            assert args[0]==addr and args[2]==f.base+0x2e9 and args[3]==4
            context=args[1];assert get(cpu,context+4)==addr and bool(get(cpu,context+32)&0x200)==interrupts
        if pc==f.kbase+f.ex['ExRaiseStatus']:
            raised.append(get(cpu,cpu.reg_read(UC_X86_REG_ESP)+4));cpu.emu_stop();return
        if pc!=f.kbase+f.kold['cow_native_mm_rva']:return
        assert cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
        sp=cpu.reg_read(UC_X86_REG_ESP);a=[get(cpu,sp+4+4*i) for i in range(4)];mm.append(a)
        assert a[0]==1 and a[2]==0 and a[1] in [addr,addr+3]
        assert get(cpu,a[3]+0x68)==f.base+0x2e9
        status=0xc0000017 if mode=='failure' else 0
        if not status and mode!='retry_failure':
            pt=next(pt for pg,pd,pt in entries if pg==a[1]&~4095);put(cpu,pt,0x1800003)
        if changed is not None:put(cpu,addr,changed)
        cpu.reg_write(UC_X86_REG_EAX,status);cpu.reg_write(UC_X86_REG_ECX,0x12345678);cpu.reg_write(UC_X86_REG_EDX,0xabcdef01)
        cpu.reg_write(UC_X86_REG_EIP,get(cpu,sp));cpu.reg_write(UC_X86_REG_ESP,sp+20)
    def refhook(cpu,pc,size,data):
        nonlocal reference_changed
        if changed is not None and pc==REFCODE+0x29 and not reference_changed:
            put(cpu,addr,changed);reference_changed=True
    h=f.u.hook_add(UC_HOOK_CODE,hook);rh=f.ref.hook_add(UC_HOOK_CODE,refhook)
    f.hit_native=0;f.stop_at=END
    try:
        f.u.emu_start(f.base+0x2c0,END+1,count=7000)
        should_raise=f.profile['admit'] and old!=0 and mode!='resident' and (not interrupts or mode in ['failure','retry_failure'])
        assert bool(raised)==should_raise,(mode,interrupts,old,raised)
        if should_raise:
            assert not incs and get(f.u,addr)==old
            assert len(mm)==(0 if not interrupts else 3 if mode=='retry_failure' else 1)
        else:
            f.ref.emu_start(REFCODE,END,count=200)
            assert f.u.reg_read(UC_X86_REG_EIP)==END and state(f.u)==state(f.ref),(mode,hex(old),changed,f.profile['name'],state(f.u),state(f.ref))
            assert get(f.u,addr)==get(f.ref,addr)
            assert len(prepares)==(1 if f.profile['admit'] and old else 0)
            assert len(incs)==(1 if f.profile['admit'] and old and changed!=0 else 0)
            assert f.hit_native==(0 if f.profile['admit'] or not old else 1)
            if f.profile['admit'] and old and mode=='cow':assert len(mm)==len(entries)
            if not old:assert not prepares and not mm and not incs
    finally:f.u.hook_del(h);f.ref.hook_del(rh)

def main():
    report=[];total_generic=0;total_loops=0
    for path in sorted(OUT.glob('*.static.json')):
        m=json.loads(path.read_text());base.structural(m);ops={x['rva']:x for x in m['operations']};direct={x['rva'] for x in m['direct_optimizations']};generic=loops=0
        for b in [0,1]:
            for profile in [PROFILES[0],PROFILES[2]]:
                f=Fixture(m['name'],profile,b)
                for item in m['items']:
                    op=ops.get(item['rva']);kind=op.get('optimization') if op else None
                    if kind=='afd_guarded_increment':continue
                    if kind=='xchg_exchange_loop':
                        for seed in range(8):
                            for eq in [False,True]:
                                for interrupts in [False,True]:loop_trial(f,item,seed,eq,interrupts);loops+=1
                    else:
                        for seed in range(4):f.trial(item,op,seed,item['rva'] in direct);generic+=1
        total_generic+=generic;total_loops+=loops
        row={'module':m['name'],'output_sha256':m['output_sha256'],'generic_cases':generic,'complete_exchange_loop_cases':loops,'passed':True};report.append(row);print(row,flush=True)
    afd_cases=0;paging_cases=0;rng=random.Random(386);inputs=EDGES+[rng.getrandbits(32) for _ in range(256)]
    for b in [0,1]:
        for profile in [PROFILES[0],PROFILES[2]]:
            f=afd_fixture(profile,b)
            for seed,old in enumerate(inputs):
                for interrupts in [False,True]:afd_trial(f,old,seed,interrupts);afd_cases+=1
        f=afd_fixture(PROFILES[0],b)
        for old in [1,7,0x7fffffff]:
            for cross in [False,True]:
                for changed in [None,0,9]:afd_trial(f,old,3,True,'cow',cross,changed);paging_cases+=1
                for mode in ['cow','failure','retry_failure']:
                    afd_trial(f,old,4,False,mode,cross);paging_cases+=1
                for mode in ['failure','retry_failure']:
                    afd_trial(f,old,5,True,mode,cross);paging_cases+=1
        for interrupts in [False,True]:
            for cross in [False,True]:afd_trial(f,0,6,interrupts,'cow',cross);paging_cases+=1
    result={'modules':report,'generic_cases':total_generic,'complete_exchange_loop_cases':total_loops,
            'afd_full_function_cases':afd_cases,'afd_paging_and_mutation_cases':paging_cases,
            'two_load_bases_both_cpu_routes':True,'native_486_original_instructions_executed':True,
            'kernel_ud_compatibility_not_entered':True,'passed':True}
    (ROOT/'reports/kernel-386-v15-static-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)
if __name__=='__main__':main()
