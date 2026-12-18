"""Independent final PE and relocation validation for every admitted Increment site."""
from pathlib import Path
import sys,json,hashlib,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from static_386_plan import metadata_ranges
OUT=ROOT/'kernel-386-v17'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    unchanged=[]
    for meta in sorted((ROOT/'kernel-386-v16').glob('*.static.json')):
        m=json.loads(meta.read_text());assert sha(OUT/m['name'])==m['output_sha256'];unchanged.append(m['name'])
    for name in ['csrsrv.dll','kernel32.dll']:assert sha(OUT/'user'/name)==sha(ROOT/'kernel-386-v16/user'/name)
    rows=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
    for path in sorted((OUT/'user').glob('*.increment.json')):
        m=json.loads(path.read_text());s=pefile.PE(str(OUT/'user-source'/m['name']));p=pefile.PE(str(OUT/'user'/m['name']))
        assert sha(OUT/'user-source'/m['name'])==m['source_sha256'] and sha(OUT/'user'/m['name'])==m['output_sha256']
        assert s.FILE_HEADER.Machine==p.FILE_HEADER.Machine==0x14c and p.verify_checksum()
        def imports(t):return [(d.dll.lower(),x.name,x.ordinal,x.address-t.OPTIONAL_HEADER.ImageBase) for d in t.DIRECTORY_ENTRY_IMPORT for x in d.imports]
        def exports(t):return [(x.name,x.ordinal,x.address,x.forwarder) for x in t.DIRECTORY_ENTRY_EXPORT.symbols] if hasattr(t,'DIRECTORY_ENTRY_EXPORT') else []
        assert imports(s)==imports(p) and exports(s)==exports(p)
        assert s.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
        fixes={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3};ranges=metadata_ranges(s)
        for op in m['operations']:
            a=op['rva'];assert not any(a<e and a+6>start for start,e,_ in ranges)
            patch=p.get_data(a,6);assert patch[0]==0xe9 and patch[-1]==0x90
            assert a+5+struct.unpack('<i',patch[1:5])[0]==op['stub_rva']
            assert not any(a<=f<a+6 for f in fixes) and op['native_rva']+2 in fixes
            assert p.get_data(op['native_rva'],6).hex()==op['original_bytes']
            assert p.get_data(op['compat_atomic_rva']-1,4)==bytes.fromhex('59f0ff01')
            assert op['eax_liveness_proof']['safe'] and op['cf_liveness_proof']['safe']
            code=p.get_data(op['stub_rva'],op['stub_size'])
            assert not any(i.mnemonic in ['cli','sti','int','int3'] for i in md.disasm(code,op['stub_rva']))
        for a,b in zip(getattr(s,'DIRECTORY_ENTRY_DEBUG',[]),getattr(p,'DIRECTORY_ENTRY_DEBUG',[])):
            n=a.struct.SizeOfData;assert s.__data__[a.struct.PointerToRawData:a.struct.PointerToRawData+n]==p.__data__[b.struct.PointerToRawData:b.struct.PointerToRawData+n]
        if m['reused_v16_selector']:
            old=json.loads((ROOT/'kernel-386-v16/user'/(m['name']+'.user.json')).read_text())
            for op in old['operations']:assert p.get_data(op['stub_rva'],op['stub_size'])==s.get_data(op['stub_rva'],op['stub_size'])
            for w in old['windows']:assert p.get_data(w['start'],w['end']-w['start'])==s.get_data(w['start'],w['end']-w['start'])
        rows.append({'module':m['name'],'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
            'unique_sites':len(m['operations']),'guest_paths':m['guest_paths'],'preferred_base':hex(m['base']),
            'old_image_size':hex(s.OPTIONAL_HEADER.SizeOfImage),'new_image_size':hex(p.OPTIONAL_HEADER.SizeOfImage),
            'fits_previous_64k_allocation':p.OPTIONAL_HEADER.SizeOfImage<=(s.OPTIONAL_HEADER.SizeOfImage+65535)&~65535,
            'native_calls_fixups_compatible_INC_PE_metadata_verified':True,'passed':True})
    result={'modules':rows,'unchanged_native_modules':unchanged,'v16_atomic_payloads_unchanged':True,
            'module_files':len(rows),'unique_sites':sum(x['unique_sites'] for x in rows),'passed':True}
    (ROOT/'reports/kernel-386-v17-pe-audit.json').write_text(json.dumps(result,indent=2)+'\n')
    assert all(x['fits_previous_64k_allocation'] for x in rows),'A modified module exceeds its previous 64K image allocation'
    print({k:v for k,v in result.items() if k not in ['modules','unchanged_native_modules']})
    print('Growing beyond old 64K allocation:',[x['module'] for x in rows if not x['fits_previous_64k_allocation']])
if __name__=='__main__':main()
