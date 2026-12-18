"""Offline hypotheses for all eleven selectors, with independent acceptance gates."""
from selector_performance_v40 import *

def main():
    rows=[]
    for item in json.loads((OUT/'eleven-selector-inventory.json').read_text())['rows']:
        name=item['module'];source=ROOT/'maxperf-v30/revision2/profile386/full'/name;raw=source.read_bytes();assert core.sha(raw)==item['image_sha256'];p=pefile.PE(data=raw);m=json.loads(source.with_name(name+'.json').read_text());rels=relocations(p)
        for kind in ['pre-specialized-386','native-targets-no-initializer']:
            b=bytearray(raw);changes=[]
            def replace(at,old,new,reason):
                assert len(old)==len(new) and p.get_data(at,len(old))==old
                assert not any(r<at+len(old) and at<r+4 for r,t in rels),('patch overlaps relocation',name,hex(at))
                off=p.get_offset_from_rva(at);b[off:off+len(new)]=new;changes.append(dict(rva=at,file_offset=off,old=old.hex(),new=new.hex(),reason=reason))
            if kind=='pre-specialized-386':
                for site in m['early_rows']:replace(site['rva'],bytes.fromhex(site['original']),bytes.fromhex(site['replacement']),'same pre-existing 386 selector record, prepared before load')
            if m.get('hook'):
                h=m['hook'];original=bytes.fromhex(h['original']);replace(h['rva'],p.get_data(h['rva'],len(original)),original,'restore original thunk hook')
            else:
                off=p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint');struct.pack_into('<I',b,off,m['original_entry_rva']);changes.append(dict(header='AddressOfEntryPoint',file_offset=off,old=raw[off:off+4].hex(),new=b[off:off+4].hex(),reason='restore pre-selector entry'))
            q=pefile.PE(data=bytes(b));q.OPTIONAL_HEADER.CheckSum=0;q.OPTIONAL_HEADER.CheckSum=q.generate_checksum();data=q.write();q=pefile.PE(data=data)
            assert len(data)==len(raw) and relocations(q)==rels
            at=m['state_rva'];end=m['entry_rva']+m['stub_size'];assert p.get_data(at,end-at)==q.get_data(at,end-at)
            allowed=set(range(p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')+4))
            for c in changes:allowed.update(range(c['file_offset'],c['file_offset']+len(bytes.fromhex(c['new']))))
            assert {i for i,(a,b) in enumerate(zip(raw,data)) if a!=b}<=allowed
            mappings=[]
            for delta in DELTAS:
                img=mapped(data,delta);before=mapped(raw,delta)
                for c in changes:
                    if 'rva' in c:assert img[c['rva']:c['rva']+len(bytes.fromhex(c['new']))]==bytes.fromhex(c['new'])
                assert img[at:end]==before[at:end];mappings.append(dict(delta=delta,sha256=core.sha(img)))
            dest=OUT/'other-selector-hypotheses'/name/(kind+'.bin');put(dest,data)
            rows.append(dict(module=name,kind=kind,path=str(dest),sha256=core.sha(data),source_sha256=core.sha(raw),changes=changes,base_mappings=mappings,initializer_storage_bytes_preserved=end-at,certified_reusable_bytes=0,source_arithmetic_contracts_not_reproved_here=True,loader_publication_contract_closed=False,CPU_contracts={cpu['name']:dict(applicable=(cpu['name']=='am386-dx40')==(kind=='pre-specialized-386'),local_initialization_cost_qualified=False,actual_Windows_load_tested=False,eligible=False) for cpu in PROFILES},installed=False,production_eligible=False))
    atomic_json(OUT/'other-selector-hypotheses.json',dict(rows=rows,passed_offline_structural_checks=True,CPU_profile_selection_must_precede_image_publication=True,unknown_CPUs_keep_reference=True,USER32_additional_optimizations_separately_measured='qualified-cost-comparison.json'))
    print('Twenty-two non-installed selector hypotheses; 154 independent base mappings; storage preserved',flush=True)

if __name__=='__main__':main()
