"""Keep user #UD support and CPU-specific COW while kernel #UD is native."""
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT/'tools/python'),str(ROOT)]
import unicorn
from unicorn import UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import pefile
from test_cpu_family_v13 import model_cpu,PROFILES
ORIGINAL=unicorn.Uc
def cpu386(*args,**kwargs):
    u=ORIGINAL(*args,**kwargs);model_cpu(u,PROFILES[0]);return u
def main():
    unicorn.Uc=cpu386
    try:
        for filename in ['test_interlocked_v12.py','test_cow_v12.py']:
            p=ROOT/filename;source=p.read_text().replace('kernel-386-v12','kernel-386-v14')
            source=source.replace("BASE+m['vga_dispatch_rva']","BASE+m['config']['hook']")
            exec(compile(source,str(p)+' (v14 adaptation)','exec'),{'__file__':str(p),'__name__':'__main__'})
    finally:unicorn.Uc=ORIGINAL
    gates=0
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        m=json.loads((ROOT/'kernel-386-v14'/(name+'.manifest.json')).read_text());p=pefile.PE(str(ROOT/'kernel-386-v14'/name))
        for cs in [8,0x1b]:
            u=ORIGINAL(UC_ARCH_X86,UC_MODE_32);base=0x80100000;frame=0x82001000
            u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
            u.mem_map(frame,4096);u.mem_write(frame+0x6c,cs.to_bytes(4,'little'));u.reg_write(UC_X86_REG_EBP,frame)
            expected=base+(m['config']['fallback'] if cs==8 else m['cpu_guard_ud_rva'])
            def hook(cpu,pc,size,data):
                if pc==expected:cpu.emu_stop()
            u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+m['config']['hook'],expected+1,count=15)
            assert u.reg_read(UC_X86_REG_EIP)==expected;gates+=1
    report={'user_interlocked_cases':sum(x['cases'] for x in json.loads((ROOT/'reports/kernel-386-v14-interlocked-tests.json').read_text())),
            'global_cow_cases':sum(x['cases'] for x in json.loads((ROOT/'reports/kernel-386-v14-cow-tests.json').read_text())),
            'user_only_ud_gate_cases':gates,'passed':True}
    (ROOT/'reports/kernel-386-v14-user-regressions.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)
if __name__=='__main__':main()
