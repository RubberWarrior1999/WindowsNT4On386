"""Offline verification of resident v16 user detours and actual CPU cache."""
from pathlib import Path
import json,sys
import verify_static_runtime_v15 as kernelverify
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
import pefile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v16'

def main():
    kernelverify.OUT=OUT;kernelverify.main()
    c=Capture(sys.argv[1],OUT);family=c.read(0xffdff138,1)[0];rows=[]
    expected=1 if family==3 else 2
    for meta in sorted((OUT/'user').glob('*.atomic.json')):
        m=json.loads(meta.read_text());p=pefile.PE(str(OUT/'user'/m['name']));base=m['base'];want=rebased(p,base)
        targets=[x for x in c.summary['processes'] if x['name'] in (['csrss.exe'] if m['name']=='csrsrv.dll' else ['csrss.exe','winlogon.exe','services.exe','lsass.exe'])]
        found=[]
        for proc in targets:
            cr3=c.val(int(proc['eprocess'],16)+0x18)
            try:
                assert c.read(base,2,cr3)==b'MZ'
            except ValueError:continue
            spans=[(x['rva'],x['patch_size']) for x in m['operations']]
            spans += [(x['stub_rva'],x['stub_size']) for x in m['operations']]
            spans += [(m['initializer_rva'],m['initializer_size'])]
            exact=0;absent=[]
            for at,n in spans:
                try:got=c.read(base+at,n,cr3)
                except ValueError:absent.append(hex(at));continue
                assert got==want[at:at+n],(m['name'],proc['name'],hex(at))
                exact+=1
            try:cache=c.read(base+m['cache_rva'],1,cr3)[0]
            except ValueError:cache=None
            assert cache in [0,expected,None],(m['name'],proc['name'],'wrong CPU path',cache)
            found.append({'process':proc['name'],'exact_ranges':exact,'nonresident_ranges':absent,
                          'cpu_cache':cache,'cpu_path_exercised':cache==expected})
        assert found and all(x['exact_ranges']>=len(m['operations']) for x in found),(m['name'],'Original detours not resident')
        if m['name']=='csrsrv.dll':
            assert any(x['cpu_path_exercised'] for x in found),'CSRSRV CPU selector not initialized'
            assert any(x['exact_ranges']==len(m['operations'])*2+1 for x in found),'CSRSRV spans not all resident'
        rows.append({'module':m['name'],'sites':len(m['operations']),'processes':found,'passed':True,
                     'boot_proves_selector_initialized':any(x['cpu_path_exercised'] for x in found),
                     'limits':'Nonresident appended KERNEL32 pages do not prove export execution during the idle boot; final stubs have separate CPL3 semantic/protection tests.'})
    path=c.folder/'static-runtime-integrity.json';result=json.loads(path.read_text())
    result.update(version='v16',user_modules=rows,csr_user_cpu_cache_matches=True,
        limits='Boot proves loaded code and per-process CPU cache initialization, not execution counts for each individual call site. Absent kernel drivers retain their prior v15 test evidence.')
    path.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(rows,indent=2))

if __name__=='__main__':main()
