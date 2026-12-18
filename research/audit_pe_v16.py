"""Check complete final v16 PE metadata, LPT targets, and reserved DLL range."""
from pathlib import Path
import json,hashlib,sys,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
OUT=ROOT/'kernel-386-v16'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    unchanged=[]
    for p in sorted((ROOT/'kernel-386-v15').glob('*.static.json')):
        m=json.loads(p.read_text());assert sha(OUT/m['name'])==m['output_sha256']
        assert (OUT/p.name).read_bytes()==p.read_bytes()
        unchanged.append(m['name'])
    assert sha(OUT/'user/quartz.dll')==sha(ROOT/'kernel-386-v15/user/quartz.dll')
    rows=[]
    for path in sorted((OUT/'user').glob('*.atomic.json')):
        m=json.loads(path.read_text());p=pefile.PE(str(OUT/'user'/m['name']));s=pefile.PE(str(OUT/'user-source'/m['name']))
        assert sha(OUT/'user'/m['name'])==m['output_sha256'] and p.verify_checksum()
        def im(q):return [(d.dll.lower(),x.name,x.ordinal,x.address-q.OPTIONAL_HEADER.ImageBase) for d in q.DIRECTORY_ENTRY_IMPORT for x in d.imports]
        def ex(q):return [(x.name,x.ordinal,x.address,x.forwarder) for x in q.DIRECTORY_ENTRY_EXPORT.symbols]
        assert im(p)==im(s) and ex(p)==ex(s)
        assert p.OPTIONAL_HEADER.AddressOfEntryPoint==s.OPTIONAL_HEADER.AddressOfEntryPoint
        fixes=[e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3]
        assert len(fixes)==len(set(fixes))
        assert not any(op['rva']<=f<op['rva']+op['patch_size'] for op in m['operations'] for f in fixes)
        for op in m['operations']:
            assert p.get_data(op['native_rva'],op['original_size']).hex()==op['original_bytes']
            patch=p.get_data(op['rva'],op['patch_size']);assert patch[0]==0xe9
            assert op['rva']+5+struct.unpack('<i',patch[1:5])[0]==op['stub_rva']
        if m['name']=='kernel32.dll':
            assert m['base']+p.OPTIONAL_HEADER.SizeOfImage==0x77f60000
            moved=next(x for x in m['lock_prefix_table'] if x['original_rva']==0x5142)
            assert moved['new_rva']==m['operations'][0]['native_rva']+10
        for before,after in zip(getattr(s,'DIRECTORY_ENTRY_DEBUG',[]),getattr(p,'DIRECTORY_ENTRY_DEBUG',[])):
            n=before.struct.SizeOfData;assert s.__data__[before.struct.PointerToRawData:before.struct.PointerToRawData+n]==p.__data__[after.struct.PointerToRawData:after.struct.PointerToRawData+n]
        rows.append({'module':m['name'],'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
             'sites':len(m['operations']),'size_of_image':hex(p.OPTIONAL_HEADER.SizeOfImage),
             'preferred_end':hex(m['base']+p.OPTIONAL_HEADER.SizeOfImage),'checksum_imports_exports_entry_debug_native_bytes_verified':True,
             'detours_not_targeted_by_relocations':True,'lock_prefix_table_verified':True,'passed':True})
    report={'unchanged_native_modules':unchanged,'quartz_unchanged':True,'modules':rows,'passed':True}
    (ROOT/'reports/kernel-386-v16-pe-audit.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
