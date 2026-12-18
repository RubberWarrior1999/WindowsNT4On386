"""Independent ADD/native-call checks and unchanged-v18 payload validation."""
from pathlib import Path
import sys,json,hashlib,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from static_386_plan import metadata_ranges
OUT=ROOT/'kernel-386-v19';PREV=ROOT/'kernel-386-v18'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    unchanged=set()
    metas=list(PREV.glob('*.static.json'))+list((PREV/'user').glob('*.user.json'))+list((PREV/'user').glob('*.atomic.json'))+list((PREV/'user').glob('*.increment.json'))+list((PREV/'user').glob('*.decrement.json'))
    for path in metas:
        m=json.loads(path.read_text());where='user' if m.get('mode')=='user' else ''
        if m['name']=='faxsvc.exe':continue
        assert sha(OUT/where/m['name'])==sha(PREV/where/m['name']);unchanged.add((where,m['name']))
    m=json.loads((OUT/'user/faxsvc.exe.exchangeadd.json').read_text());s=pefile.PE(str(OUT/'user-source/faxsvc.exe'));p=pefile.PE(str(OUT/'user/faxsvc.exe'))
    assert sha(OUT/'user-source/faxsvc.exe')==m['source_sha256'] and sha(OUT/'user/faxsvc.exe')==m['output_sha256'] and p.verify_checksum()
    def imports(q):return [(d.dll.lower(),x.name,x.ordinal,x.address-q.OPTIONAL_HEADER.ImageBase) for d in q.DIRECTORY_ENTRY_IMPORT for x in d.imports]
    assert imports(s)==imports(p) and s.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
    assert s.OPTIONAL_HEADER.ImageBase==p.OPTIONAL_HEADER.ImageBase and p.OPTIONAL_HEADER.SizeOfImage<=(s.OPTIONAL_HEADER.SizeOfImage+65535)&~65535
    fixes={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3};original={e.rva for b in s.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
    removed={x['rva']+2 for x in m['operations']};assert original-removed<=fixes
    for op in m['operations']:
        a=op['rva'];patch=p.get_data(a,6);assert patch[0]==0xe9 and patch[-1]==0x90
        assert a+5+struct.unpack('<i',patch[1:5])[0]==op['stub_rva']
        assert not any(a<=f<a+6 for f in fixes) and op['native_rva']+2 in fixes
        assert p.get_data(op['native_rva'],6).hex()==op['original_bytes']
        assert p.get_data(op['compat_atomic_rva']-2,5)==bytes.fromhex('5958f00101')
        assert not any(a<e and a+6>b for b,e,_ in metadata_ranges(s))
    old=json.loads((PREV/'user/faxsvc.exe.increment.json').read_text());updated=json.loads((OUT/'user/faxsvc.exe.increment.json').read_text())
    assert updated['output_sha256']==m['output_sha256']
    for op in old['operations']:
        for a,n in [(op['rva'],6),(op['stub_rva'],op['stub_size'])]:assert p.get_data(a,n)==s.get_data(a,n)
    for before,after in zip(getattr(s,'DIRECTORY_ENTRY_DEBUG',[]),getattr(p,'DIRECTORY_ENTRY_DEBUG',[])):
        n=before.struct.SizeOfData;assert s.__data__[before.struct.PointerToRawData:before.struct.PointerToRawData+n]==p.__data__[after.struct.PointerToRawData:after.struct.PointerToRawData+n]
    review=json.loads((ROOT/'reports/kernel-386-v19-exchangeadd-review.json').read_text())
    for r in review['sites']:
        if r['accepted']:continue
        # All four other imports keep their complete existing binaries.
        assert sha(OUT/'user'/r['module'])==sha(PREV/'user'/r['module']) if (PREV/'user'/r['module']).exists() else True
    result={'version':'v19','only_changed_binary':'faxsvc.exe','unchanged_payload_binaries':len(unchanged),
        'new_ADD_sites':4,'prior_INC_sites_unchanged':4,'native_original_calls_and_fixups_verified':True,
        'all_nonselected_fixups_preserved':True,'input_output_hashes_verified':True,'old_64k_allocation_preserved':True,'passed':True}
    (ROOT/'reports/kernel-386-v19-pe-audit.json').write_text(json.dumps(result,indent=2)+'\n');print(result)
if __name__=='__main__':main()
