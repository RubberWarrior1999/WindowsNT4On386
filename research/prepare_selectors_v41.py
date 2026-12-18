from v41_common import *
from pe_layout_v41 import compact

def main():
    inventory=read(V40/'eleven-selector-inventory.json');meta=read(OUT/'metadata-history.json');prior=read(V40/'other-selector-hypotheses.json');rows=[];space=[];layouts=[]
    for item in inventory['rows']:
        name=item['module'];raw=(ROOT/'maxperf-v30/revision2/profile386/full'/name).read_bytes();assert core.sha(raw)==item['image_sha256']
        p=pefile.PE(data=raw);m=read(ROOT/'maxperf-v30/revision2/profile386/full'/(name+'.json'))
        end=m['entry_rva']+m['stub_size'];sec=p.get_section_by_rva(m['state_rva']);page_start=(m['state_rva']+4095)&~4095;page_end=(sec.VirtualAddress+sec.SizeOfRawData)&~4095
        potential=end-m['state_rva'];padding=m['entry_rva']-m['table_rva']-12*m['pages']-24*m['sites']
        space.append(dict(module=name,state_bytes=64,page_header_bytes=12*m['pages'],record_bytes=24*m['sites'],table_alignment_bytes=padding,body_bytes=m['stub_size'],potential_selector_bytes=potential,potential_trailing_full_page_bytes=max(0,page_end-page_start),certified_bytes=0,physical_reduction_actual=0,SizeOfImage_reduction_actual=0,residency_reduction_measured=None,reuse_priority=['XADD','CMPXCHG','BSWAP']))
        for cpu in PROFILES:
            kind='pre-specialized-386' if cpu['name']=='am386-dx40' else 'native-targets-no-initializer'
            old=next(r for r in prior['rows'] if r['module']==name and r['kind']==kind)
            source=Path(old['path']) if name!='user32.dll' else V40/'profiles'/cpu['name']/'user32-performance.candidate.bin'
            data=source.read_bytes();dest=OUT/'profiles'/cpu['name']/name;put(dest,data)
            rows.append(dict(module=name,CPU=cpu,path=str(dest),sha256=sha(dest),selector_source_sha256=core.sha(raw),arithmetic_policy='v40 measured USER32 Performance' if name=='user32.dll' else kind,initializer_bypassed=True,storage_preserved=True,dynamic_conditions_retained=['image relocation by Windows loader','page permissions, demand paging and COW by Windows memory manager','existing lock-prefix/UP-MP and other non-selector fixups'],CPU_binding_required_before_publication=True,unknown_or_mismatched_CPU_policy='retain reference image',runtime_image_contract_closed=False,production_eligible=False))
        if page_end<=page_start:layouts.append(dict(module=name,status='NO_COMPLETE_TRAILING_PAGE',certified_bytes=0));continue
        original=Path(meta['originals'][name]['path']).read_bytes()
        # One 386 byte hypothesis per module; all other profiles retain independent contracts.
        candidate=(OUT/'profiles/am386-dx40'/name).read_bytes()
        for move in [False,True]:
            variant='raw-and-virtual' if move else 'raw-keep-virtual-gap'
            try:
                data,evidence=compact(candidate,original,page_start,page_end,move);dest=OUT/'layout-hypotheses'/name/(variant+'.bin');put(dest,data)
                layouts.append(dict(module=name,variant=variant,status='OFFLINE_STRUCTURAL_PASS_ONLY',path=str(dest),sha256=sha(dest),source_sha256=core.sha(candidate),removed_RVA=[page_start,page_end],**evidence))
            except (AssertionError,StopIteration) as error:layouts.append(dict(module=name,variant=variant,status='BLOCKED',reason=str(error),certified_bytes=0))
    emit('profile-hypotheses.json',dict(rows=rows,total=55,sites=486,active_images_modified=False))
    emit('space-map.json',dict(rows=space,potential_selector_bytes=sum(r['potential_selector_bytes'] for r in space),certified_bytes=0))
    emit('layout-hypotheses.json',dict(rows=layouts,raw_and_virtual_metrics_separate=True,not_authorized_for_integration=True))
    print('55 CPU/module payload hypotheses;',len(layouts),'layout results;',sum(r['status']=='OFFLINE_STRUCTURAL_PASS_ONLY' for r in layouts),'offline passes',flush=True)
if __name__=='__main__':main()
