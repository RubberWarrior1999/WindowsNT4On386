"""Regression for metadata and lookup-table bytes mistaken for instructions."""
from pathlib import Path
import json
from static_386_plan import inspect,metadata_ranges,OUT
import pefile
ROOT=Path(__file__).resolve().parent

def main():
    rows=[]
    for name,expected in [('wldap32.dll',{0x1c382,0x1c3c2,0x1c406}),('asycfilt.dll',{0x2d04})]:
        plan,_=inspect((OUT/'user-source'/name).read_bytes(),wanted_ops={'bswap'})
        assert not plan['items'] and not plan['failed'] and not plan['rejected']
        assert {x['rva'] for x in plan['excluded_pe_metadata']}==expected
        assert not (OUT/'user'/name).exists(),'False-positive binary must not ship'
        rows.append({'name':name,'excluded_rvas':[hex(x) for x in sorted(expected)],'passed':True})
    admitted=0
    for path in list(OUT.glob('*.static.json'))+list((OUT/'user').glob('*.user.json')):
        m=json.loads(path.read_text());source=OUT/('user-source' if m.get('mode')=='user' else 'source')/m['name']
        p=pefile.PE(data=source.read_bytes());ranges=metadata_ranges(p)
        for w in m['windows']:
            assert not any(w['start']<b and w['end']>a for a,b,_ in ranges),(m['name'],w)
        admitted+=len(m.get('items',m.get('operations',[])))
    result={'metadata_regressions':rows,'admitted_sites_outside_known_metadata':admitted,'passed':True}
    (ROOT/'reports/kernel-386-v14-metadata-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result,flush=True)
if __name__=='__main__':main()
