"""Execute final PE bytes: CPU routes, flags, COW, failure and thread changes."""
from cas_folds_v22 import *
import random
import test_static_386_v14 as fixture
import test_static_v15 as loops
from test_static_386_v14 import Fixture,REGS,STACK,REFCODE,put,rebased
from test_cpu_family_v13 import PROFILES
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
from make_fast_cas_iso import unlocked

EDGES=[0,1,0x7fff,0x8000,0x7fffffff,0x80000000,0xffffffff,0xa5a55a5a]


def state(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS)}


def test_folder(folder,variant=None):
    (folder/'source').mkdir(parents=True,exist_ok=True)
    shutil.copyfile(ROOT/'cas-fast-v20/ntoskrnl.exe',folder/'ntoskrnl.exe')
    km=json.loads((ROOT/'kernel-386-v20/ntoskrnl.exe.static.json').read_text())
    km['output_sha256']=core.sha((folder/'ntoskrnl.exe').read_bytes())
    (folder/'ntoskrnl.exe.static.json').write_text(json.dumps(km))
    shutil.copyfile(ROOT/'kernel-386-v20/ntkrnlmp.exe',folder/'ntkrnlmp.exe')
    shutil.copyfile(ROOT/'kernel-386-v20/ntkrnlmp.exe.static.json',folder/'ntkrnlmp.exe.static.json')
    if variant:
        m=json.loads((OUT/('win32k-'+variant+'.json')).read_text())
        shutil.copyfile(OUT/('win32k-'+variant+'.sys'),folder/'win32k.sys')
        shutil.copyfile(Path(m['source']),folder/'source/win32k.sys')
        source_meta=ROOT/'kernel-386-v20/win32k.sys.static.json' if variant=='up' else ROOT/'reports/iso-v21/mp-modules/win32k.sys.static.json'
        metadata=json.loads(source_meta.read_text());metadata['output_sha256']=m['output_sha256']
        (folder/'win32k.sys.static.json').write_text(json.dumps(metadata))
    fixture.OUT=folder


def driver_fold(f,seed,change=None,mode='resident',interrupts=True):
    op=next(x for x in f.meta['operations'] if x.get('optimization')=='whole_loop_lock_and')
    addr=f.base+0xb81c;entries=loops.pages(f,addr,cow=mode!='resident');old=EDGES[seed%8];mask=EDGES[(seed+3)%8]
    values={n:0x12345678 for n in REGS};values.update(eax=old^1,edx=mask,esp=STACK)
    flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
    for cpu in [f.u,f.ref]:
        for n,r in REGS.items():cpu.reg_write(r,values[n])
        cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,addr,old)
    raw=f.oldimage[0x360e:0x361c];f.ref.mem_write(REFCODE,raw)
    prepares=[];mm=[];raises=[];commits=[];changed=[False]
    def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
    def hook(u,pc,size,data):
        if pc==f.base+op['compat_atomic_rva']:
            assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200;commits.append(True)
        if pc==f.kbase+f.kmeta['helpers'][MEM_EXPORT]:prepares.append(True)
        if pc==f.kbase+f.ex['ExRaiseStatus']:
            raises.append(get(u,u.reg_read(UC_X86_REG_ESP)+4));u.emu_stop();return
        if pc!=f.kbase+f.kold['cow_native_mm_rva']:return
        assert u.reg_read(UC_X86_REG_EFLAGS)&0x200
        sp=u.reg_read(UC_X86_REG_ESP);args=[get(u,sp+4+4*i) for i in range(4)];mm.append(args)
        assert args[0]==1 and args[2]==0 and get(u,args[3]+0x68)==f.base+0x3612
        if mode!='failure':put(u,entries[0][2],0x1800003)
        if change is not None:put(u,addr,change)
        u.reg_write(UC_X86_REG_EAX,0xc0000017 if mode=='failure' else 0)
        u.reg_write(UC_X86_REG_ECX,0xabababab);u.reg_write(UC_X86_REG_EDX,0xcdcdcdcd)
        u.reg_write(UC_X86_REG_EIP,get(u,sp));u.reg_write(UC_X86_REG_ESP,sp+20)
    def reference(u,pc,size,data):
        if pc==REFCODE+4 and change is not None and not changed[0]:put(u,addr,change);changed[0]=True
    h=f.u.hook_add(UC_HOOK_CODE,hook);rh=f.ref.hook_add(UC_HOOK_CODE,reference)
    try:
        f.hit_native=0;f.stop_at=f.base+0x361c;f.u.emu_start(f.base+0x360e,f.stop_at+1,count=6000)
        bad=f.profile['admit'] and mode!='resident' and (not interrupts or mode=='failure')
        if bad:
            untouched=change if change is not None and mm else old
            assert raises and not commits and get(f.u,addr)==untouched,(raises,commits,hex(get(f.u,addr)),hex(untouched))
        else:
            f.ref.emu_start(REFCODE,REFCODE+14,count=50)
            assert state(f.u)==state(f.ref),(f.profile['name'],mode,seed,state(f.u),state(f.ref))
            assert get(f.u,addr)==get(f.ref,addr)
            assert len(commits)==int(f.profile['admit'])
            assert len(prepares)==int(f.profile['admit'])
    finally:f.u.hook_del(h);f.ref.hook_del(rh)


def bts_trial(f,m,site,old,expected,desired,flags=0x202,mode='resident',change=None,unaligned=False):
    addr=0x81003041 if unaligned else 0x81003040
    entries=loops.pages(f,addr,cow=mode!='resident')
    f.mapref(STACK-0x10000,0x20000)
    put(f.u,f.base+m['cas_iat_rva'],f.kbase+f.ex['InterlockedCompareExchange'])
    stop=f.base+site+5;f.stop_at=stop;f.hit_native=0
    # The reference uses the real fastcall signature and complete native return.
    ref=core.assemble('call target; jmp 0x61000005; target: mov eax,[esp+4]; cmpxchg dword ptr [ecx],edx; ret 4;',REFCODE)
    # Return point is REFCODE+5; the JMP there is never executed.
    f.ref.mem_write(REFCODE,ref)
    ref_cas=next(x.address for x in Cs(CS_ARCH_X86,CS_MODE_32).disasm(ref,REFCODE) if x.mnemonic=='cmpxchg')
    values={n:0x456789ab for n in REGS};values.update(esp=STACK-4,ecx=addr,edx=desired,eax=0x87654321)
    for cpu in [f.u,f.ref]:
        for n,r in REGS.items():cpu.reg_write(r,values[n])
        cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,addr,old);put(cpu,STACK-4,expected)
    bts=[];tail=[];prepares=[];mm=[];raises=[];mutated=[False]
    def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
    def hook(u,pc,size,data):
        if pc==f.base+m['bts_rva']:
            assert f.profile['admit'] and not u.reg_read(UC_X86_REG_EFLAGS)&0x200
            bts.append(get(u,addr))
        if pc==f.base+m['native_tail_rva']:tail.append(True)
        if pc==f.kbase+f.kmeta['helpers'][MEM_EXPORT]:
            sp=u.reg_read(UC_X86_REG_ESP);a=[get(u,sp+4+4*i) for i in range(4)];prepares.append(a)
            assert a[0]==addr and a[2]==f.kbase+f.ex['InterlockedCompareExchange']+4 and a[3]==4
            assert get(u,a[1]+28)==expected and get(u,a[1]+24)==addr and get(u,a[1]+20)==desired
        if pc==f.kbase+f.ex['ExRaiseStatus']:
            raises.append(get(u,u.reg_read(UC_X86_REG_ESP)+4));u.emu_stop();return
        if pc!=f.kbase+f.kold['cow_native_mm_rva']:return
        assert u.reg_read(UC_X86_REG_EFLAGS)&0x200
        sp=u.reg_read(UC_X86_REG_ESP);a=[get(u,sp+4+4*i) for i in range(4)];mm.append(a)
        assert a[0]==1 and a[2]==0 and get(u,a[3]+0x68)==f.kbase+f.ex['InterlockedCompareExchange']+4
        if mode not in ['failure','retry_failure']:put(u,entries[0][2],0x1800003)
        if change is not None:put(u,addr,change)
        u.reg_write(UC_X86_REG_EAX,0xc0000017 if mode=='failure' else 0)
        u.reg_write(UC_X86_REG_ECX,0xeeeeeeee);u.reg_write(UC_X86_REG_EDX,0xdddddddd)
        u.reg_write(UC_X86_REG_EIP,get(u,sp));u.reg_write(UC_X86_REG_ESP,sp+20)
    def reference(u,pc,size,data):
        if pc==ref_cas and change is not None and not mutated[0]:put(u,addr,change);mutated[0]=True
    h=f.u.hook_add(UC_HOOK_CODE,hook);rh=f.ref.hook_add(UC_HOOK_CODE,reference)
    try:
        f.u.emu_start(f.base+site,stop+1,count=9000)
        bad=f.profile['admit'] and mode!='resident' and (not flags&0x200 or mode in ['failure','retry_failure'])
        if bad:
            # An injected competing writer remains observable even when the
            # subsequent paging operation fails. Our helper must not overwrite
            # that writer, nor mistake the injected change for its own commit.
            untouched=change if change is not None and mm else old
            assert raises and not bts and get(f.u,addr)==untouched,(raises,bts,mm,hex(get(f.u,addr)),hex(untouched))
            assert len(mm)==(0 if not flags&0x200 else 3 if mode=='retry_failure' else 1)
        else:
            f.ref.emu_start(REFCODE,REFCODE+5,count=100)
            assert f.u.reg_read(UC_X86_REG_EIP)==stop
            assert state(f.u)==state(f.ref),(m['variant'],hex(site),f.profile['name'],mode,hex(old),hex(expected),hex(desired),state(f.u),state(f.ref))
            assert get(f.u,addr)==get(f.ref,addr)
            fresh=old if change is None else change
            eligible=f.profile['admit'] and not unaligned and desired==expected|0x8000
            assert len(bts)==int(eligible and expected==fresh)
            assert bool(tail)==(not eligible)
            assert len(prepares)==int(f.profile['admit'])
            if f.profile['admit'] and mode=='cow':assert len(mm)==1
    finally:f.u.hook_del(h);f.ref.hook_del(rh)


def exchange_paging(f,op,cross,changed):
    addr=0x81003fff if cross else 0x81003040;entries=loops.pages(f,addr,cow=True)
    values={n:0x12345678 for n in REGS};values.update(esp=STACK,ecx=addr,edx=0x12345678,eax=5)
    for cpu in [f.u,f.ref]:
        for n,r in REGS.items():cpu.reg_write(r,values[n])
        cpu.reg_write(UC_X86_REG_EFLAGS,0xa97);put(cpu,addr,5)
    f.ref.mem_write(REFCODE,f.original.get_data(op['rva'],5));mm=[];commits=[];mutated=[False]
    def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
    def hook(u,pc,size,data):
        if pc==f.base+op['compat_xchg_rva']:
            assert not u.reg_read(UC_X86_REG_EFLAGS)&0x200;commits.append(get(u,addr))
        if pc!=f.kbase+f.kold['cow_native_mm_rva']:return
        assert u.reg_read(UC_X86_REG_EFLAGS)&0x200
        sp=u.reg_read(UC_X86_REG_ESP);a=[get(u,sp+4+4*i) for i in range(4)];mm.append(a)
        assert a[0]==1 and a[2]==0 and get(u,a[3]+0x68)==f.base+op['rva']
        pt=next(pt for pg,pd,pt in entries if pg==a[1]&~4095);put(u,pt,0x1800003);put(u,addr,changed)
        u.reg_write(UC_X86_REG_EAX,0);u.reg_write(UC_X86_REG_ECX,0xabcdef01);u.reg_write(UC_X86_REG_EDX,0x87654321)
        u.reg_write(UC_X86_REG_EIP,get(u,sp));u.reg_write(UC_X86_REG_ESP,sp+20)
    def reference(u,pc,size,data):
        if pc==REFCODE and not mutated[0]:put(u,addr,changed);mutated[0]=True
    h=f.u.hook_add(UC_HOOK_CODE,hook);rh=f.ref.hook_add(UC_HOOK_CODE,reference)
    try:
        f.hit_native=0;f.stop_at=f.base+op['rva']+5;f.u.emu_start(f.base+op['rva'],f.stop_at+1,count=7000)
        f.ref.emu_start(REFCODE,REFCODE+5,count=50)
        assert state(f.u)==state(f.ref) and get(f.u,addr)==get(f.ref,addr)==0x12345678
        assert commits==[changed] and len(mm)==len(entries)
    finally:f.u.hook_del(h);f.ref.hook_del(rh)


def main():
    test_folder(OUT);driver_cases=0;fold_cases=0;paging=0
    for name in ['ndistapi.sys','halncr.dll']:
        m=json.loads((OUT/(name+'.static.json')).read_text());fixture.structural(m)
        for base in [0,1]:
            for profile in PROFILES[:3]:
                f=Fixture(name,profile,base)
                operations={x['rva']:x for x in m['operations']}
                for item in m['items']:
                    op=operations[item['rva']]
                    if op.get('optimization')=='xchg_exchange_loop':
                        for seed in range(8):
                            for equal in [False,True]:
                                for interrupts in [False,True]:loops.loop_trial(f,item,seed,equal,interrupts);driver_cases+=1
                    elif op.get('optimization')=='whole_loop_lock_and':
                        for seed in range(8):
                            for interrupts in [False,True]:driver_fold(f,seed,interrupts=interrupts);fold_cases+=1
                    else:
                        for seed in range(4):f.trial(item,op,seed);driver_cases+=1
            f=Fixture(name,PROFILES[0],base,allow_paging=True)
            if name=='halncr.dll':
                for mode in ['cow','failure']:
                    for changed in [None,0,0xdeadbeef]:
                        driver_fold(f,3,changed,mode);paging+=1
                driver_fold(f,3,None,'cow',False);paging+=1
            else:
                for op in m['operations']:
                    for cross in [False,True]:
                        for changed in [0,9,0xffffffff]:exchange_paging(f,op,cross,changed);paging+=1
        print(name,'final code verified',flush=True)
    bts_cases=0;bts_paging=0
    for variant in ['up','mp']:
        folder=OUT/('fixture-'+variant);test_folder(folder,variant)
        m=json.loads((OUT/('win32k-'+variant+'.json')).read_text())
        for base in [0,1]:
            for profile in PROFILES:
                f=Fixture('win32k.sys',profile,base,kernel_name='ntkrnlmp.exe' if variant=='mp' else None)
                for site in CALLS:
                    for match in [False,True]:
                        bts_trial(f,m,site,7,7 if match else 6,(7 if match else 6)|0x8000,0xa97 if match else 2);bts_cases+=1
            f=Fixture('win32k.sys',PROFILES[0],base,allow_paging=True,kernel_name='ntkrnlmp.exe' if variant=='mp' else None)
            for old in EDGES:
                for match in [False,True]:
                    expected=old if match else old^0x10000
                    for interrupts in [False,True]:
                        bts_trial(f,m,CALLS[0],old,expected,expected|0x8000,0xa97 if interrupts else 0x897);bts_cases+=1
            for changed in [0,0x8007,0x10007,0xffffffff]:
                bts_trial(f,m,CALLS[1],7,7,0x8007,mode='cow',change=changed);bts_paging+=1
            for mode in ['failure','retry_failure','cow']:
                bts_trial(f,m,CALLS[2],7,7,0x8007,flags=2 if mode=='cow' else 0x202,mode=mode);bts_paging+=1
            for unaligned,desired in [(True,0x8007),(False,9)]:
                bts_trial(f,m,CALLS[3],7,7,desired,unaligned=unaligned);bts_cases+=1
        print('WIN32K',variant,'shared guarded BTS and all 11 calls verified',flush=True)
    result=dict(passed=True,driver_cases=driver_cases,whole_and_loop_cases=fold_cases,driver_paging_cases=paging,
        win32k_call_cases=bts_cases,win32k_paging_error_concurrency_cases=bts_paging,
        cpu_profiles=13,two_load_bases=True,win32k_variants=['UP','MP'],
        actual_UP_and_MP_kernel_helpers_tested=True,
        full_word_mismatch_does_not_set_bit=True,unexpected_operands_use_original_callee=True,
        native_486_plus_uses_original_callee=True,IF_and_registers_and_arithmetic_flags_preserved=True)
    (OUT/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)


if __name__=='__main__':main()
