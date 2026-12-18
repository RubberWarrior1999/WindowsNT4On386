"""Independent DEC detour, native-call, PE and preserved-code checks."""
from pathlib import Path
import sys,json,hashlib,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from static_386_plan import metadata_ranges
OUT=ROOT/'kernel-386-v18';PREV=ROOT/'kernel-386-v17'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    native=[]
    for meta in PREV.glob('*.static.json'):
        m=json.loads(meta.read_text());assert sha(OUT/m['name'])==m['output_sha256'];native.append(m['name'])
    for name in ['csrsrv.dll','kernel32.dll']:assert sha(OUT/'user'/name)==sha(PREV/'user'/name)
    rows=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
    for path in sorted((OUT/'user').glob('*.decrement.json')):
        m=json.loads(path.read_text());s=pefile.PE(str(OUT/'user-source'/m['name']));p=pefile.PE(str(OUT/'user'/m['name']))
        assert sha(OUT/'user-source'/m['name'])==m['source_sha256'] and sha(OUT/'user'/m['name'])==m['output_sha256']
        assert p.verify_checksum() and s.FILE_HEADER.Machine==p.FILE_HEADER.Machine==0x14c
        def imports(t):return [(d.dll.lower(),x.name,x.ordinal,x.address-t.OPTIONAL_HEADER.ImageBase) for d in t.DIRECTORY_ENTRY_IMPORT for x in d.imports]
        def exports(t):return [(x.name,x.ordinal,x.address,x.forwarder) for x in t.DIRECTORY_ENTRY_EXPORT.symbols] if hasattr(t,'DIRECTORY_ENTRY_EXPORT') else []
        assert imports(s)==imports(p) and exports(s)==exports(p)
        assert s.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
        assert p.OPTIONAL_HEADER.SizeOfImage<=(s.OPTIONAL_HEADER.SizeOfImage+65535)&~65535
        fixes={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3};ranges=metadata_ranges(s)
        original_fixes={e.rva for b in s.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
        removed={x['rva']+2 for x in m['operations']}
        assert original_fixes-removed<=fixes,'A pre-existing nonselected fixup was lost'
        for op in m['operations']:
            a=op['rva'];patch=p.get_data(a,6)
            assert patch[0]==0xe9 and patch[-1]==0x90 and a+5+struct.unpack('<i',patch[1:5])[0]==op['stub_rva']
            assert not any(a<=f<a+6 for f in fixes) and op['native_rva']+2 in fixes
            assert not any(a<e and a+6>start for start,e,_ in ranges)
            assert p.get_data(op['native_rva'],6).hex()==op['original_bytes']
            assert p.get_data(op['compat_atomic_rva']-1,4)==bytes.fromhex('59f0ff09')
            assert op['eax_liveness_proof']['safe'] and op['cf_liveness_proof']['safe']
            assert not any(i.mnemonic in ['cli','sti','int','int3'] for i in md.disasm(p.get_data(op['stub_rva'],op['stub_size']),op['stub_rva']))
        preserved=0
        for suffix in ['.increment.json','.user.json']:
            oldpath=PREV/'user'/(m['name']+suffix)
            if not oldpath.exists():continue
            old=json.loads(oldpath.read_text());current=json.loads((OUT/'user'/(m['name']+suffix)).read_text())
            assert current['output_sha256']==m['output_sha256']
            for op in old['operations']:
                assert p.get_data(op['rva'],6 if suffix=='.increment.json' else 2)==s.get_data(op['rva'],6 if suffix=='.increment.json' else 2)
                assert p.get_data(op['stub_rva'],op['stub_size'])==s.get_data(op['stub_rva'],op['stub_size']);preserved+=1
        for before,after in zip(getattr(s,'DIRECTORY_ENTRY_DEBUG',[]),getattr(p,'DIRECTORY_ENTRY_DEBUG',[])):
            n=before.struct.SizeOfData;assert s.__data__[before.struct.PointerToRawData:before.struct.PointerToRawData+n]==p.__data__[after.struct.PointerToRawData:after.struct.PointerToRawData+n]
        rows.append({'module':m['name'],'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
            'unique_sites':len(m['operations']),'paths':m['guest_paths'],'image_size':hex(p.OPTIONAL_HEADER.SizeOfImage),
            'fits_old_64k_allocation':True,'legacy_operation_spans_preserved':preserved,
            'uses_verified_padding':bool(m.get('verified_padding')),'reuses_prior_selector':m['reused_v16_selector'],
            'all_nonselected_fixups_preserved':True,'passed':True})
    result={'modules':rows,'native_payloads_unchanged':native,'v16_user_atomics_unchanged':True,
            'unique_sites':sum(x['unique_sites'] for x in rows),'module_files':len(rows),'passed':True}
    (ROOT/'reports/kernel-386-v18-pe-audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k not in ['modules','native_payloads_unchanged']})
if __name__=='__main__':main()
