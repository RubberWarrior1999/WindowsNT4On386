"""Check final v15 resident opcodes, helper bindings and module presence."""
from pathlib import Path
import sys,json,hashlib
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
import pefile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15'

def main():
    c=Capture(sys.argv[1],OUT);modules={m['name'].lower():m for m in c.modules()};rows=[]
    for name in ['ntoskrnl.exe','win32k.sys','vga.dll','afd.sys','serrdr.sys','streams.sys']:
        if name not in modules:
            rows.append({'name':name,'loaded':False});continue
        base=int(modules[name]['base'],16);m=json.loads((OUT/(name+'.static.json')).read_text());binary=(OUT/name).read_bytes();p=pefile.PE(data=binary);want=rebased(p,base)
        spans=[(w['start'],w['end']-w['start']) for w in m['windows']]+[(x['stub_rva'],x['stub_size']) for x in m['operations']]
        spans += [(x['rva'],len(bytes.fromhex(x['new_bytes']))) for x in m['direct_optimizations']]
        exact=discarded=absent=0
        for at,n in spans:
            section=p.get_section_by_rva(at)
            if section is not None and section.Characteristics&0x02000000:discarded+=1;continue
            try:got=c.read(base+at,n)
            except ValueError:absent+=1;continue
            assert got==want[at:at+n],(name,hex(at));exact+=1
        bound=True
        if name=='win32k.sys':bound=all(c.val(base+rva)==c.ex[symbol] for symbol,rva in m['helpers'].items())
        if name=='vga.dll':
            via=m['helpers']['via_win32k'];wb=c.val(base+via['anchor_iat_rva'])-via['anchor_export_rva']
            bound=wb==int(modules['win32k.sys']['base'],16) and all(c.val(wb+m['helpers'][symbol])==c.ex[symbol] for symbol in ['I386StaticCpuCompatible','I386StaticPrepareWrite'])
        assert bound
        optimized=0
        for op in m['operations']:
            if op.get('optimization')!='xchg_exchange_loop':continue
            at=op['compat_xchg_rva'];assert c.read(base+at,2)==p.get_data(at,2);optimized+=1
        rows.append({'name':name,'loaded':True,'output_sha256':hashlib.sha256(binary).hexdigest(),
                     'exact_ranges':exact,'discardable_ranges_skipped':discarded,'nonresident_ranges':absent,
                     'xchg_sites_exact':optimized,'helper_bindings_correct':bound})
    assert rows[0]['loaded'] and rows[0]['xchg_sites_exact']==76
    family=c.read(0xffdff138,1)[0];assert family in [3,4]
    assert int(c.summary['bugcheck'][0],16)==0
    result={'label':sys.argv[1],'cpu_family':family,'modules':rows,'v15_kernel_xchg_bytes_verified':76,
            'bugcheck':c.summary['bugcheck'],'passed':True,
            'limits':'Boot confirms resident kernel/GDI code. Drivers absent from this module list have semantic and paging-model tests, not a boot workload.'}
    (c.folder/'static-runtime-integrity.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)
if __name__=='__main__':main()
