from kernel_cas_v20 import *
def main():
    m=json.loads((OUT/'cas.json').read_text());rows=[]
    for name,path0,path1,changed in [('ntoskrnl.exe',BASE/'ntoskrnl.exe',OUT/'ntoskrnl.exe',[(0x588bc,6),(0x1c680,6)]),
                                    ('kernel32.dll',BASE/'user/kernel32.dll',OUT/'user/kernel32.dll',[(0x514c,8)])]:
        p=pefile.PE(str(path0));q=pefile.PE(str(path1));assert q.verify_checksum()
        assert p.OPTIONAL_HEADER.ImageBase==q.OPTIONAL_HEADER.ImageBase and p.OPTIONAL_HEADER.AddressOfEntryPoint==q.OPTIONAL_HEADER.AddressOfEntryPoint
        def ex(x):return {(s.name,s.ordinal):s.address for s in x.DIRECTORY_ENTRY_EXPORT.symbols}
        def imp(x):return [(d.dll,s.name,s.ordinal,s.address-x.OPTIONAL_HEADER.ImageBase) for d in x.DIRECTORY_ENTRY_IMPORT for s in d.imports]
        assert ex(p)==ex(q) and imp(p)==imp(q)
        oldrel={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3};newrel={e.rva for b in q.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3};assert oldrel<=newrel
        for at,n in changed:
            b=q.get_data(at,n);assert b[0]==0xe9;assert not any(at<=r<at+n for r in newrel)
        # Every earlier reviewed detour/stub remains byte-identical.
        metas=[BASE/'ntoskrnl.exe.static.json'] if name=='ntoskrnl.exe' else [BASE/'user/kernel32.dll.atomic.json']
        preserved=0
        for meta in metas:
            v=json.loads(meta.read_text())
            for op in v.get('operations',v.get('items',[])):
                at=op['rva'];n=op.get('patch_size') or op.get('size') or 5;assert p.get_data(at,n)==q.get_data(at,n),(name,hex(at),n);preserved+=1
                if 'stub_rva' in op:
                    assert p.get_data(op['stub_rva'],op['stub_size'])==q.get_data(op['stub_rva'],op['stub_size']);preserved+=1
        if name=='kernel32.dll':assert q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage==0x60000 and q.get_data(0x5154,11)==p.get_data(0x5154,11)
        rows.append(dict(name=name,source_sha256=sha(path0.read_bytes()),output_sha256=sha(path1.read_bytes()),prior_ranges_exact=preserved,imports_exports_unchanged=True,all_original_relocations_preserved=True))
    unchanged=[]
    for src in BASE.rglob('*'):
        if src.is_file() and src.suffix.lower() in ['.exe','.dll','.sys','.drv','.tsp']:
            rel=src.relative_to(BASE)
            if {'source','user-source'}.intersection(rel.parts):continue
            if rel.as_posix() in ['ntoskrnl.exe','user/kernel32.dll']:continue
            assert (OUT/rel).read_bytes()==src.read_bytes();unchanged.append(str(rel))
    report=dict(passed=True,version='v20',changed=rows,unchanged_payload_binaries=unchanged,native_cmpxchg_original=True)
    (OUT/'pe-audit.json').write_text(json.dumps(report,indent=2)+'\n')
    build=json.loads((OUT/'build-report.json').read_text());build.update(version='v20',installed=False,cas_helper=True,only_new_changed_binaries=['ntoskrnl.exe','kernel32.dll']);(OUT/'build-report.json').write_text(json.dumps(build,indent=2)+'\n')
    print('PE audit passed:',len(unchanged),'unchanged payload binaries;',rows)
if __name__=='__main__':main()
