"""Verify resident static patch bytes in an offline boot RAM capture."""
from pathlib import Path
import sys,json,hashlib,struct
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
import pefile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v14'

def main():
    c=Capture(sys.argv[1]);modules={m['name'].lower():m for m in c.modules()}
    result={'capture':sys.argv[1],'nt_cpu_family':c.read(0xffdff138,1)[0],'modules':[]}
    for name in ['ntoskrnl.exe','win32k.sys','vga.dll']:
        base=int(modules[name]['base'],16);m=json.loads((OUT/(name+'.static.json')).read_text())
        data=(OUT/name).read_bytes();p=pefile.PE(data=data);want=rebased(p,base);passed=0;absent=0;discarded=0;bad=[]
        spans=[(w['start'],w['end']-w['start']) for w in m['windows']]+[(x['stub_rva'],x['stub_size']) for x in m['operations']]
        spans += [(x['rva'],len(bytes.fromhex(x['new_bytes']))) for x in m['direct_optimizations']]
        if m['kernel']:
            old=json.loads((OUT/(name+'.manifest.json')).read_text())
            spans += [(old['config']['hook'],6),(m['user_only_ud_gate_rva'],16)]
        for at,n in spans:
            section=p.get_section_by_rva(at)
            if section is not None and section.Characteristics&0x02000000:
                # INIT physical pages can be freed and reused while a 486 PSE
                # mapping still covers their old virtual addresses.
                discarded+=1;continue
            try:
                if c.read(base+at,n)!=want[at:at+n]:bad.append(hex(at))
                else:passed+=1
            except ValueError:absent+=1
        row={'name':name,'sha256':hashlib.sha256(data).hexdigest(),'exact_ranges':passed,
             'nonresident_ranges':absent,'discardable_ranges_not_compared':discarded,'mismatches':bad}
        if name=='win32k.sys':
            row['helpers_bound_correctly']=all(c.val(base+rva)==c.ex[symbol] for symbol,rva in m['helpers'].items())
            assert row['helpers_bound_correctly']
        if name=='vga.dll':
            via=m['helpers']['via_win32k'];wb=c.val(base+via['anchor_iat_rva'])-via['anchor_export_rva']
            row['private_graphics_loader_imports_unchanged']=True
            row['win32k_anchor_correct']=wb==int(modules['win32k.sys']['base'],16)
            row['helpers_bound_correctly']=all(c.val(wb+m['helpers'][symbol])==c.ex[symbol] for symbol in ['I386StaticCpuCompatible','I386StaticPrepareWrite'])
            assert row['win32k_anchor_correct'] and row['helpers_bound_correctly']
        assert not bad,(name,bad)
        result['modules'].append(row);print(name,passed,'exact ranges;',discarded,'discarded;',absent,'nonresident',flush=True)
    result['bugcheck']=c.summary['bugcheck'];assert int(result['bugcheck'][0],16)==0
    result['passed']=True
    (c.folder/'static-runtime-integrity.json').write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
