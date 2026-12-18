"""Current bounded stack-FLAGS merges and per-cohort coverage, no image edits."""
from v58_common import *
from catalog_atomic_EA_fold_v58 import patch_rows
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter


def main():
    proof=read(OUT/'atomic-FLAG-merge/normal-contract.json');assert proof['passed']
    pattern=bytes.fromhex(proof['original']);candidate=bytes.fromhex(proof['same_size_candidate'])
    compact=bytes.fromhex(proof['compact_candidate']);assert len(pattern)==len(candidate)==16 and len(compact)==12
    inventory=read(PARENT/'context-zero20/import-consumers/inventory.json');paths={r['name']:ROOT/r['image']for r in inventory['importers']}
    paths['ntoskrnl.exe']=REF/'sources/ntoskrnl.exe'
    ranking=read(OUT/'selection/inline-atomic-caller-priority-201535.json');by_prefix={(r['module'],r['current_prefix_RVA']):r for r in ranking['rows']}
    kernel=read(PARENT/'context-zero20/direct-caller-census.json');imports=read(PARENT/'context-zero20/import-consumers/caller-bindings.json')
    prefixes=[dict(module='ntoskrnl.exe',**r)for r in kernel['records']]+[dict(module=m['module'],**r)for m in imports['modules']for r in m['prefixes']]
    resolution=read(PARENT/'context-domain-profile386-r1-caller-resolution.json')
    special=resolution['prefix_start']-resolution['WIN32K_base'];prefixes.append(dict(module='win32k.sys',prefix_RVA=special,prefix_bytes=resolution['prefix_bytes']))
    rows=[];unknown=[];conflicts=[];count=Counter();covered=Counter();md=Cs(CS_ARCH_X86,CS_MODE_32)
    current_init=read(OUT/'initialization/current-canonical-code-tables-and-candidate-preservation.json')
    for name,path in paths.items():
        image=pe(path.read_bytes());data=image.get_memory_mapped_image();manifest=read(ROOT/'kernel-386-v15'/(name+'.static.json'))
        ap=ROOT/'boolean-v25/full'/(name+'.json')
        active_rows=(current_init['early_table']['rows']+current_init['late_table']['rows'])if name=='ntoskrnl.exe'else None
        oldrows=list(patch_rows(read(ap)))if ap.exists()else[]
        start=0
        while True:
            start=data.find(pattern,start)
            if start<0:break
            at=start;start+=1
            operation=next((o for o in manifest['operations']if o['stub_rva']<=at<o['stub_rva']+o['stub_size']),None)
            if operation:
                candidates=[p for p in prefixes if p['module']==name and operation['stub_rva']<=p['prefix_RVA']<=at]
                parent=max(candidates,key=lambda r:r['prefix_RVA'])if candidates else None
            else:parent=next((p for p in prefixes if p['module']==name and p['prefix_RVA']==special and special<=at<special+256),None)if name=='win32k.sys'else None
            if parent is None:
                unknown.append(dict(module=name,window_RVA=at,reason='No bound memory-prefix/private-frame provenance; no frequency or reusable-space credit.'));continue
            if image.get_data(at+16,2)!=bytes.fromhex('619d'):
                unknown.append(dict(module=name,window_RVA=at,reason='Next instructions are not direct POPAD/POPFD; liveness composition not assumed.'));continue
            ops=list(md.disasm(candidate,at));assert [i.mnemonic for i in ops]==['xor','and','xor']
            assert ops[0].op_str=='ecx, dword ptr [ebp + 0x20]'and ops[-1].op_str=='dword ptr [ebp + 0x20], ecx'
            relocs=[f.rva for b in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[])for f in b.entries if f.type and at<=f.rva<at+16]
            if active_rows is not None:overlap=[r for r in active_rows if r['target_RVA']<at+16 and at<r['target_RVA']+r['size']]
            else:overlap=[r for r in oldrows if r.get('module',name).lower()==name and r['rva']<at+16 and at<r['end_rva']]
            entry=by_prefix.get((name,parent['prefix_RVA']));events=entry['observed_helper_entries']if entry else 0
            row=dict(module=name,window_RVA=at,bytes=16,original=pattern.hex(),same_size_replacement=candidate.hex(),compact_replacement=compact.hex(),
                prefix_RVA=parent['prefix_RVA'],original_instruction_RVA=operation['rva']if operation else None,
                observed_entries_in_201535_cohort=events,current_slot_popad_popfd_PC_preserved=True,
                canonical_sha256=sha(path),relocations_in_window=relocs,activation_overlap=overlap,
                potential_compact_body_bytes=4,actual_reusable_PE_bytes=0)
            if relocs or overlap:conflicts.append(row);continue
            rows.append(row);count[name]+=1;covered[name]+=events
    keys=[(r['module'],r['prefix_RVA'])for r in rows]
    assert len(keys)==len(set(keys)),'Do not count multiple merges for one helper invocation as separate entry savings'
    emit('atomic-FLAG-merge/bounded-occurrences-and-frequency.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        normal_proof_sha256=sha(OUT/'atomic-FLAG-merge/normal-contract.json'),rows=rows,sites=len(rows),sites_by_module=dict(count),
        observed_entries_covered=sum(covered.values()),observed_entries_by_module=dict(covered),
        unqualified_matches=unknown,activation_or_relocation_conflicts=conflicts,potential_compact_body_bytes=4*len(rows),actual_reusable_PE_bytes=0,
        actual_current_kernel_activation_tables_used=True,other_module_historical_manifest_not_claimed_universal_reference_closure=True,
        nonarithmetic_flags_and_required_output_preserved_not_exact_internal_debug_states=True,
        one_fewer_private_stack_write_per_bound_execution_not_an_OS_speedup_claim=True,
        no_CPU_OS_or_accepted_query_replay=True,no_PE_written_or_admitted=True))
    print('FLAGS merge bounded sites',len(rows),dict(count),'observed entries covered',sum(covered.values()),
        'potential compact body bytes',4*len(rows),'actualPE0;unqualified matches',len(unknown),'conflicts',len(conflicts),flush=True)


if __name__=='__main__':main()
