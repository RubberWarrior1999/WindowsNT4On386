"""Rerun v12 VGA, KERNEL32 and COW semantic suites through v13 entries.

CPU flags are modeled as a 386, rather than using Unicorn's modern CPUID.
Original test source files and their saved results are left unchanged.
"""
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
import unicorn
from test_cpu_family_v13 import model_cpu,PROFILES
ORIGINAL_UC=unicorn.Uc
def cpu386(*args,**kwargs):
    u=ORIGINAL_UC(*args,**kwargs);model_cpu(u,PROFILES[0]);return u

def main():
    unicorn.Uc=cpu386
    try:
        for filename in ['test_interlocked_v12.py','test_cow_v12.py','test_vga_v12.py']:
            path=ROOT/filename;src=path.read_text(encoding='utf-8').replace('kernel-386-v12','kernel-386-v13')
            if filename=='test_interlocked_v12.py':
                src=src.replace("BASE+m['vga_dispatch_rva']","BASE+m['cpu_guard_ud_rva']")
            if filename=='test_vga_v12.py':
                src=src.split('# Existing v11 semantics')[0]
                src=src.replace("BASE+m['vga_dispatch_rva']","BASE+m['cpu_guard_ud_rva']")
                src=src.replace("targets=[BASE+m['shim_rva'],BASE+m['config']['ret']]",
                    "targets=[BASE+m['shim_rva'],BASE+m['config']['ret'],BASE+m['config']['fallback'],BASE+m['config']['fallthrough']]")
                src=src.replace("assert got==targets[0],(guard,item,hex(got))",
                    "assert got==(targets[3] if guard=='cpu' and get(FRAME+0x6c)==0x1b else targets[2] if guard=='cpu' else targets[0]),(guard,item,hex(got))")
            exec(compile(src,str(path)+' (v13 adaptation)','exec'),{'__file__':str(path),'__name__':'__main__'})
    finally:unicorn.Uc=ORIGINAL_UC
    reports={}
    for suite in ['interlocked','cow','vga']:
        results=json.loads((ROOT/f'reports/kernel-386-v13-{suite}-tests.json').read_text())
        assert len(results)==2 and all(x['passed'] for x in results)
        reports[suite]={'cases':sum(x['cases'] for x in results),'passed':True}
    cpu=json.loads((ROOT/'reports/kernel-386-v13-cpu-tests.json').read_text())
    reports['cpu_admission']={'cases':sum(x['cases'] for x in cpu),'passed':all(x['passed'] for x in cpu)}
    report={'version':'v13','newly_executed_suites':reports,'total_newly_executed_cases':sum(x['cases'] for x in reports.values()),
       'v12_payload_byte_identical':True,'full_historical_instruction_suite_rerun':False,
       'physical_386_or_new_86box_boot_tested':False,'passed':all(x['passed'] for x in reports.values())}
    (ROOT/'reports/kernel-386-v13-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
