"""Per-CPU measured proposals, same image identity, no media integration."""
from prepare_selector_v39 import *
OUT=ROOT/'superopt-v40';OUT.mkdir(exist_ok=True)
PROFILES=json.loads((ROOT/'superopt-v39/pit-seed-0/selector39-s0/manifest.json').read_text())['profiles']

def main():
    original=(ROOT/'superopt-v38/loaded-payloads/user32.dll').read_bytes();performance=(ROOT/'superopt-v39/prepared/user32-prepared-386-plus-noimul.candidate.bin').read_bytes()
    costs=json.loads((ROOT/'superopt-v39/timing-comparison.json').read_text());joint=json.loads((ROOT/'superopt-v38/timing-comparison.json').read_text());rows=[]
    for cpu in PROFILES:
        measured=[r for r in costs['rows'] if r['CPU']==cpu['name']];whole=[r for r in joint['rows'] if r['CPU']==cpu['name'] and r['baseline']==('effective386' if cpu['name']=='am386-dx40' else 'original')]
        assert len(measured)==6 and len(whole)==1 and all(r['benefit_reproducible'] for r in measured+whole)
        folder=OUT/'profiles'/cpu['name'];put(folder/'user32-performance.candidate.bin',performance)
        rows.append(dict(CPU=cpu,source_sha256=core.sha(original),payload_sha256=core.sha(performance),path=str(folder/'user32-performance.candidate.bin'),additional_windows=measured,joint_window=whole[0],selected_by_local_image_and_CPU_cost=True,frequency_transferred=False,reference_and_loader_contract_certified=False,production_eligible=False))
    atomic_json(OUT/'profile-selection.json',dict(profiles=rows,strict_source_sha256=core.sha(original),identical_bytes_do_not_merge_CPU_contracts=True))
    alias=[]
    for name,raw,base in [('U40OLD.DLL',original,0x62000000),('U40PERF.DLL',performance,0x63000000)]:
        p=pefile.PE(data=raw);oldbase=p.OPTIONAL_HEADER.ImageBase;p.relocate_image(base);p.OPTIONAL_HEADER.ImageBase=base;p.OPTIONAL_HEADER.CheckSum=0;data=p.write();p=pefile.PE(data=data);p.OPTIONAL_HEADER.CheckSum=p.generate_checksum();data=p.write();q=pefile.PE(data=data)
        for delta in DELTAS:mapped(data,delta)
        dest=OUT/'loader-lab'/name;put(dest,data);alias.append(dict(name=name,path=str(dest),sha256=core.sha(data),parent_sha256=core.sha(raw),preferred_base=base,parent_base=oldbase,rebased_fixture=True,selector_or_original_entry=q.OPTIONAL_HEADER.AddressOfEntryPoint,relocation_checks=7))
    put(OUT/'loader-lab/U40BAD.DLL',b'MZ'+bytes(126));atomic_json(OUT/'loader-fixtures.json',dict(images=alias,aliases_not_identical_to_system_USER32=True,duplicate_module_lifecycle_requires_empirical_validation=True))
    print('Five independently selected Performance contracts; two relocated loader fixtures',flush=True)

if __name__=='__main__':main()
