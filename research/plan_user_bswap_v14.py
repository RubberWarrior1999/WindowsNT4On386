"""Inventory user-mode BSWAP candidates without claiming measured hotness."""
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from inspect_installed_boot import FAT16
from static_386_plan import inspect
OUT=ROOT/'kernel-386-v14';SRC=OUT/'user-source'
def main():
    if '--cached' in sys.argv:
        previous=json.loads((OUT/'user-bswap-plan.json').read_text());results=[]
        for old in previous['modules']:
            plan,_=inspect((SRC/old['name']).read_bytes(),wanted_ops={'bswap'})
            plan.update(name=old['name'],guest_path=old['guest_path'],mode='user');results.append(plan)
            print(plan['name'],len(plan['items']),'BSWAP;',len(plan['failed']),'unplanned;',len(plan['rejected']),'rejected',flush=True)
        previous['modules']=results
        (OUT/'user-bswap-plan.json').write_text(json.dumps(previous,indent=2)+'\n');return
    SRC.mkdir(exist_ok=True);fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');results=[]
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
    for path in fs.files:
        if not path.lower().endswith(('.dll','.exe','.ocx')):continue
        data=fs.content(path)
        if not data.startswith(b'MZ'):continue
        try:p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([1])
        except pefile.PEFormatError:continue
        imports=[d.dll.decode().lower() for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])]
        if any(n in ['ntoskrnl.exe','hal.dll','win32k.sys'] for n in imports):continue
        sites=[]
        for s in p.sections:
            if not s.Characteristics&0x20000000:continue
            sites.extend(i.address for i in md.disasm(s.get_data(),s.VirtualAddress) if i.mnemonic=='bswap')
        if not sites:continue
        plan,_=inspect(data,wanted_ops={'bswap'});plan.update(name=path.rsplit('/',1)[1].lower(),guest_path=path,mode='user')
        (SRC/plan['name']).write_bytes(data);results.append(plan)
        print(plan['name'],len(plan['items']),'BSWAP;',len(plan['failed']),'unplanned;',len(plan['rejected']),'rejected',flush=True)
    fs.close()
    report={'modules':results,'frequency_profiled':False,'note':'Static inventory; frequently executed sites require workload measurement. Covers all safely planned user BSWAP sites rather than claiming unmeasured hotness.'}
    (OUT/'user-bswap-plan.json').write_text(json.dumps(report,indent=2)+'\n')
    print('USER TOTAL',sum(len(m['items']) for m in results),flush=True)
if __name__=='__main__':main()
