"""Run cached user BSWAP stubs at CPL3, with cold and warm selectors."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
from test_static_386_v14 import rebased,REGS
from test_cpu_family_v13 import model_cpu,PROFILES
OUT=ROOT/'kernel-386-v14/user';STACK=0x72010000;BOOT=0x61000000;GDT=BOOT+4096
def descriptor(access):return struct.pack('<HHBBBB',0xffff,0,0,access,0xcf,0)
def fixture(meta,profile,base):
    p=pefile.PE(str(OUT/meta['name']));u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,rebased(p,base))
    u.mem_map(STACK-0x10000,0x20000);u.mem_map(BOOT,8192)
    u.mem_write(GDT,bytes(8)+descriptor(0x9a)+descriptor(0x92)+descriptor(0xfa)+descriptor(0xf2))
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,39,0));u.mem_write(BOOT,b'\xcf')
    # Enable alignment checking too; the AC detection sequence uses aligned
    # DWORD stack accesses while AC is transiently set at CPL3.
    u.reg_write(UC_X86_REG_CR0,u.reg_read(UC_X86_REG_CR0)|0x40000)
    calls=model_cpu(u,profile);events={'end':0,'init':0,'native':0}
    native={base+x['native_rva'] for x in meta['operations']}
    def hook(cpu,pc,size,data):
        if pc==events['end']:cpu.emu_stop();return
        if pc==base+meta['initializer_rva']:events['init']+=1
        if pc in native:
            events['native']+=1;assert not profile['admit'],'Native BSWAP reached on 386'
    u.hook_add(UC_HOOK_CODE,hook)
    return u,calls,events
def main():
    results=[]
    for path in sorted(OUT.glob('*.user.json')):
        m=json.loads(path.read_text());cases=0
        for base in [0x50000000,0x51000000]:
            for profile in [PROFILES[i] for i in [0,1,2,3,4,6]]:
                u,calls,events=fixture(m,profile,base)
                for op in m['operations']:
                    u.mem_write(base+m['cache_rva'],b'\0');start_calls=len(calls);start_init=events['init']
                    for seed in range(8):
                        rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
                        values[op['reg']]=[0,1,0xffffffff,0x80000000,0x12345678,0x01020304,rng.getrandbits(32),rng.getrandbits(32)][seed]
                        flags=2|((seed*0x357)&0xed5)
                        # A kernel-mode bootstrap IRET enters the tested code
                        # with real user selectors; the product contains no IRET.
                        for n,r in REGS.items():u.reg_write(r,values[n])
                        if u.reg_read(UC_X86_REG_CS)&3==0:
                            u.reg_write(UC_X86_REG_CS,8);u.reg_write(UC_X86_REG_SS,16)
                            for reg in [UC_X86_REG_DS,UC_X86_REG_ES]:u.reg_write(reg,0x23)
                            u.reg_write(UC_X86_REG_ESP,STACK-0x8000)
                            u.mem_write(STACK-0x8000,struct.pack('<IIIII',base+op['stub_rva'],0x1b,flags,STACK,0x23))
                            begin=BOOT
                        else:
                            u.reg_write(UC_X86_REG_EFLAGS,flags);begin=base+op['stub_rva']
                        events['end']=base+op['stub_rva']+op['stub_size'];events['native']=0
                        before=len(calls);u.emu_start(begin,events['end']+1,count=600)
                        assert u.reg_read(UC_X86_REG_EIP)==events['end'] and u.reg_read(UC_X86_REG_CS)&3==3
                        for n,r in REGS.items():
                            expected=int.from_bytes(values[n].to_bytes(4,'little'),'big') if n==op['reg'] else values[n]
                            assert u.reg_read(r)==expected,(m['name'],op,profile['name'],seed,n)
                        assert u.reg_read(UC_X86_REG_EFLAGS)==flags,(m['name'],op,'flags',hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(flags))
                        assert bytes(u.mem_read(base+m['cache_rva'],1))==bytes([1 if profile['admit'] else 2])
                        assert events['native']==(0 if profile['admit'] else 1)
                        if seed:assert len(calls)==before,'Warm path repeated CPUID'
                        cases+=1
                    assert events['init']-start_init==1
                    assert calls[start_calls:]==([0,1] if profile['id'] else [])
        row={'module':m['name'],'sites':len(m['operations']),'cases':cases,'executed_at_cpl3':True,
             'cold_and_warm_cache_verified':True,'six_cpu_profiles_and_two_bases':True,'passed':True}
        results.append(row);print(row,flush=True)
    (ROOT/'reports/kernel-386-v14-user-bswap-tests.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
