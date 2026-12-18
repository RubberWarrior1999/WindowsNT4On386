"""All 99 final XCHG detours execute the real preflight before atomic commit."""
from pathlib import Path
import json,struct,random
from test_static_v15 import Fixture,PROFILES,pages,REGS,STACK,REFCODE,state,put
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15'

def main():
    rows=[]
    for name in ['ntoskrnl.exe','serrdr.sys','streams.sys']:
        m=json.loads((OUT/(name+'.static.json')).read_text());ops=[x for x in m['operations'] if x.get('optimization')=='xchg_exchange_loop'];count=0
        for basecase in [0,1]:
            f=Fixture(name,PROFILES[0],basecase,allow_paging=True)
            for op in ops:
                for cross in [False,True]:
                    for changed in [0,9,0xffffffff]:
                        addr=0x81003fff if cross else 0x81003040;entries=pages(f,addr,cow=True)
                        rng=random.Random(changed);values={n:rng.getrandbits(32) for n in REGS};values.update(esp=STACK,ecx=addr,eax=5,edx=0x12345678)
                        flags=0xa97;raw=f.original.get_data(op['rva'],5);f.ref.mem_write(REFCODE,raw)
                        for cpu in [f.u,f.ref]:
                            for n,r in REGS.items():cpu.reg_write(r,values[n])
                            cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,addr,5)
                        prepares=[];mm=[];commits=[];mutated=[False]
                        def get(cpu,a):return int.from_bytes(cpu.mem_read(a,4),'little')
                        def hook(cpu,pc,size,data):
                            if pc==f.base+op['compat_xchg_rva']:
                                assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;commits.append(get(cpu,addr))
                            if pc==f.kbase+f.kmeta['helpers']['I386StaticPrepareWrite']:
                                sp=cpu.reg_read(UC_X86_REG_ESP);args=[get(cpu,sp+4+4*i) for i in range(4)];prepares.append(args)
                                assert args[0]==addr and args[2]==f.base+op['rva'] and args[3]==4
                                assert get(cpu,args[1]+28)==5 and get(cpu,args[1]+20)==0x12345678
                            if pc!=f.kbase+f.kold['cow_native_mm_rva']:return
                            assert cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
                            sp=cpu.reg_read(UC_X86_REG_ESP);args=[get(cpu,sp+4+4*i) for i in range(4)];mm.append(args)
                            assert args[0]==1 and args[2]==0 and get(cpu,args[3]+0x68)==f.base+op['rva']
                            pt=next(pt for pg,pd,pt in entries if pg==args[1]&~4095);put(cpu,pt,0x1800003);put(cpu,addr,changed)
                            cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_ECX,0xabcdef01);cpu.reg_write(UC_X86_REG_EDX,0x87654321)
                            cpu.reg_write(UC_X86_REG_EIP,get(cpu,sp));cpu.reg_write(UC_X86_REG_ESP,sp+20)
                        def reference(cpu,pc,size,data):
                            if pc==REFCODE and not mutated[0]:put(cpu,addr,changed);mutated[0]=True
                        h=f.u.hook_add(UC_HOOK_CODE,hook);rh=f.ref.hook_add(UC_HOOK_CODE,reference)
                        try:
                            f.hit_native=0;f.stop_at=f.base+op['rva']+5
                            f.u.emu_start(f.base+op['rva'],f.stop_at+1,count=6000)
                            f.ref.emu_start(REFCODE,REFCODE+5,count=20)
                            assert f.u.reg_read(UC_X86_REG_EIP)==f.stop_at and state(f.u)==state(f.ref)
                            assert get(f.u,addr)==get(f.ref,addr)==0x12345678 and f.u.reg_read(UC_X86_REG_EAX)==changed
                            assert len(prepares)==1 and len(mm)==len(entries) and commits==[changed] and f.hit_native==0
                            count+=1
                        finally:f.u.hook_del(h);f.ref.hook_del(rh)
        row={'module':name,'sites':len(ops),'cases':count,'two_load_bases':True,'cross_page_cow':True,
             'post_prepare_value_returned':True,'commit_if0_and_paging_if1':True,'native_486_path_untouched':True,'passed':True}
        rows.append(row);print(row,flush=True)
    assert sum(x['cases'] for x in rows)==1188
    (ROOT/'reports/kernel-386-v15-xchg-paging-tests.json').write_text(json.dumps(rows,indent=2)+'\n')
if __name__=='__main__':main()
