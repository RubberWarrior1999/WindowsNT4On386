"""Rebase raw HIGHLOW sites only; pefile serialization must not rewrite INT RVAs."""
from selector_performance_v40 import *

def raw_rebase(raw,base):
    p=pefile.PE(data=raw);delta=base-p.OPTIONAL_HEADER.ImageBase;b=bytearray(raw);seen=set()
    for at,kind in relocations(p):
        assert kind==3 and at not in seen;seen.add(at);off=p.get_offset_from_rva(at);struct.pack_into('<I',b,off,(struct.unpack_from('<I',b,off)[0]+delta)&0xffffffff)
    struct.pack_into('<I',b,p.OPTIONAL_HEADER.get_field_absolute_offset('ImageBase'),base)
    check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',b,check,0);struct.pack_into('<I',b,check,pefile.PE(data=bytes(b)).generate_checksum())
    q=pefile.PE(data=bytes(b))
    for x,y in zip(p.DIRECTORY_ENTRY_IMPORT,q.DIRECTORY_ENTRY_IMPORT):
        assert x.dll==y.dll and [(i.name,i.ordinal) for i in x.imports]==[(i.name,i.ordinal) for i in y.imports]
        assert p.get_data(x.struct.OriginalFirstThunk,4*(len(x.imports)+1))==q.get_data(y.struct.OriginalFirstThunk,4*(len(y.imports)+1))
    return bytes(b)

def main():
    rows=[];defects=[]
    for name,source,base in [('U40OLD.DLL',ROOT/'superopt-v38/loaded-payloads/user32.dll',0x62000000),('U40PERF.DLL',OUT/'profiles/am386-dx40/user32-performance.candidate.bin',0x63000000)]:
        raw=source.read_bytes();data=raw_rebase(raw,base);bad=(OUT/'loader-lab'/name).read_bytes();p=pefile.PE(data=raw);q=pefile.PE(data=data);changes=[i for i,(a,b) in enumerate(zip(data,bad)) if a!=b];assert len(changes)>0
        checks=[]
        for delta in DELTAS:
            moved=raw_rebase(data,base+delta);oracle=bytearray(mapped(data,delta));final=pefile.PE(data=moved).get_memory_mapped_image()
            # Only header ImageBase/checksum differ from a loader's relocation map.
            for key in ['ImageBase','CheckSum']:
                off=q.OPTIONAL_HEADER.get_field_absolute_offset(key);oracle[off:off+4]=final[off:off+4]
            assert bytes(oracle)==final
            checks.append(dict(delta=delta,raw_rebase_sha256=core.sha(moved),loader_oracle_equal=True))
        dest=OUT/'loader-lab-r2'/name;put(dest,data);rows.append(dict(name=name,path=str(dest),sha256=core.sha(data),parent_sha256=core.sha(raw),preferred_base=base,rebased_fixture=True,relocation_checks=checks,imports_preserved=True))
        defects.append(dict(name=name,bad_sha256=core.sha(bad),correct_sha256=core.sha(data),unexpected_serialization_byte_count=len(changes),first_differences=[dict(offset=i,bad=bad[i],correct=data[i]) for i in changes[:24]],historical_bad_fixture_preserved=True))
    put(OUT/'loader-lab-r2/U40BAD.DLL',(OUT/'loader-lab/U40BAD.DLL').read_bytes())
    atomic_json(OUT/'loader-fixtures-r2.json',dict(images=rows,aliases_not_identical_to_system_USER32=True,duplicate_module_lifecycle_requires_empirical_validation=True))
    atomic_json(OUT/'loader-serialization-regression.json',dict(passed=True,defects=defects,root_cause='pefile relocate_image plus write serializes import lookup thunks as rebased IAT VAs instead of preserving import-name RVAs',observed_fault=dict(exception='0xc0000005',PC='0x77f6ae81',address='0xc4040338',derivation='2 * 0x62000000 + 0x40338'),scope='test fixture generation; original system USER32 and ISO unchanged',regression='Raw rebasing must preserve all import names, ordinals and lookup table bytes; verify serialized image independently at seven bases'))
    print('Repaired two experimental fixtures; import serialization regression and fourteen mappings passed',flush=True)

if __name__=='__main__':main()
