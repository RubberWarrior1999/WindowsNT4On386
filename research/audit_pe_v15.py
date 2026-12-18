"""Final PE integrity and exact preservation of 486 native instructions."""
from pathlib import Path
import json,hashlib,sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
def main():
    rows=[];changed=[];exchange=0
    for path in sorted((ROOT/'kernel-386-v15').glob('*.static.json')):
        m=json.loads(path.read_text());data=(path.parent/m['name']).read_bytes();p=pefile.PE(data=data)
        before=(ROOT/'kernel-386-v14'/m['name']).read_bytes();old=pefile.PE(data=before)
        source=pefile.PE(data=(path.parent/'source'/m['name']).read_bytes())
        assert p.verify_checksum() and hashlib.sha256(data).hexdigest()==m['output_sha256']
        if data!=before:changed.append(m['name'])
        slots=lambda q:{s.address:(d.dll,s.name,s.ordinal if s.import_by_ordinal else None) for d in q.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        assert slots(p)==slots(old)
        if m['kernel']:
            for field in ['static_helpers','static_ud_user_gate_rva','cpu_guard_ud_rva','cpu_guard_cow_rva','cow_pf_call_rva']:
                a=json.loads((ROOT/'kernel-386-v14'/(m['name']+'.manifest.json')).read_text());b=json.loads((path.parent/(m['name']+'.manifest.json')).read_text());assert a[field]==b[field]
            start=min(m['helpers'].values());end=m['user_only_ud_gate_rva']+16
            assert p.get_data(start,end-start)==old.get_data(start,end-start),'CPU/paging/user-only gate prefix changed'
            exports=lambda q:{s.name:(s.ordinal,s.address) for s in q.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
            assert exports(p)==exports(old)
        items={x['rva']:x for x in m['items']}
        for op in m['operations']:
            original=bytes.fromhex(items[op['rva']]['bytes']);assert p.get_data(op['native_rva'],len(original))==original
            if op.get('optimization')=='xchg_exchange_loop':
                assert p.get_data(op['compat_xchg_rva'],2)==bytes.fromhex('8707');exchange+=1
            if op.get('optimization')=='afd_guarded_increment':
                assert p.get_data(0x2c6,0x2fe-0x2c6)==source.get_data(0x2c6,0x2fe-0x2c6)
                assert p.get_data(op['native_prologue_rva'],6)==source.get_data(0x2c0,6)
                assert p.get_data(op['compat_lock_inc_rva'],3)==bytes.fromhex('f0ff06')
        fixes=[e.rva for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type]
        assert len(fixes)==len(set(fixes))==m['new_relocations']
        rows.append({'module':m['name'],'output_sha256':m['output_sha256'],'changed_from_v14':data!=before,
                     'checksum_imports_relocations_and_native_opcodes_verified':True,'passed':True})
    assert exchange==99 and set(changed)=={'ntoskrnl.exe','afd.sys','serrdr.sys','streams.sys'}
    result={'modules':rows,'modified_binaries':changed,'xchg_loops':exchange,'native_486_preserved':True,'passed':True}
    (ROOT/'reports/kernel-386-v15-pe-audit.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)
if __name__=='__main__':main()
