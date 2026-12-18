from selector_performance_v40 import *
import collections,importlib.util
def main():
    folder=ROOT/'maxperf-v30/revision2/profile386/full';rows=[];skipped=[]
    for file in sorted(folder.glob('*.json')):
        m=json.loads(file.read_text())
        if not all(k in m for k in ['output_sha256','entry_rva','stub_size','early_rows']):skipped.append(dict(file=str(file),reason='aggregate or no emitted initializer',sites=m.get('sites')));continue
        binary=file.with_suffix('');raw=binary.read_bytes();assert core.sha(raw)==m['output_sha256'];pe=pefile.PE(data=raw)
        sites=m.get('early_rows',[]);branches=[];unresolved=[]
        for r in sites:
            old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement'])
            try:a=list(instructions(old));b=list(instructions(new))
            except ValueError:unresolved.append(dict(rva=r['rva'],reason='patch fragment is not a standalone decoded sequence'));continue
            if any(i.mnemonic in ['call','jmp'] for i in a+b):branches.append(r['rva'])
        rows.append(dict(module=m['module'],image_sha256=core.sha(raw),manifest_sha256=core.sha(file.read_bytes()),user_image=m.get('user_image'),selector_entry=m['entry_rva'],original_entry=m.get('original_entry_rva'),hook=m.get('hook'),sites=m['sites'],pages=m['pages'],body_bytes=m['stub_size'],site_kinds=dict(collections.Counter(r.get('kind','unknown') for r in sites)),unresolved_fragments=unresolved,opportunities=dict(initialization_work=True,per_operation_branch_sites=branches,per_operation_branch_saving_proved=False,table_and_body_recovery_potential=True,additional_specialized_instruction_optimization_requires_new_search=True),CPU_contracts_closed=False,frequency=None,certified_free_bytes=0))
    atomic_json(OUT/'selector-inventory.json',dict(rows=rows,skipped=skipped,all_scanned_manifests_hash_bound=True,scope='Current revision2/profile386 initializer manifests; not every historical helper',no_foreign_frequencies=True))
    raw=(ROOT/'superopt-v38/loaded-payloads/user32.dll').read_bytes();p=pefile.PE(data=raw);s=next(s for s in p.sections if s.VirtualAddress<=0x4f000<s.VirtualAddress+s.Misc_VirtualSize);tail=p.get_data(0x4f2a8,0x50000-0x4f2a8)
    graph=json.loads((ROOT/'superopt-v39/reference-closure.json').read_text());regions=[]
    for r in graph['regions']:regions.append(dict(r,bytes=r['end']-r['start'],alignment=next((a for a in [4096,256,64,16,8,4,2] if r['start']%a==0),1),section=s.Name.rstrip(b'\0').decode(),section_flags=s.Characteristics,PE_read=True,PE_write=True,PE_execute=True,runtime_permissions_not_inferred_from_PE=True,certified_free=False))
    atomic_json(OUT/'space-and-reuse.json',dict(regions=regions,contiguous_potential_bytes=680,certified_bytes=0,priority=['XADD','CMPXCHG','BSWAP'],privilege='USER32 Ring 3; CLI/STI based kernel helpers inadmissible',reuse_constraints=['same image and family contract','all entry/control/read/copy references closed','preserve fault and COW semantics','no increased branch cost on hot paths','relocation and initialization lifecycle closed'],tail_page=dict(start=0x4f000,end=0x50000,unclaimed_trailing_bytes=len(tail),trailing_bytes_zero=not any(tail),zero_fill_is_not_certificate=True),file_comparison=dict(file_size=len(raw),FileAlignment=p.OPTIONAL_HEADER.FileAlignment,SectionAlignment=p.OPTIONAL_HEADER.SectionAlignment,SizeOfImage=p.OPTIONAL_HEADER.SizeOfImage,certified_file_reduction=0,certified_reserved_memory_reduction=0,conditional_page_removal='Only if entire last .386fix page is certified: possible raw 4096-byte compaction with relocation-section file pointer and debug raw pointers updated; later .reloc VA stays 0x50000, so SizeOfImage does not shrink. Runtime commitment must be measured.',debug_directory_present=bool(p.OPTIONAL_HEADER.DATA_DIRECTORY[6].Size),overlay_start=p.get_overlay_data_start_offset()),helper_reintegration_approved=0))
    shared=ROOT.parent/'x86-selector-retirement-v1';model=(ROOT/'selector_contract_v40.py').read_bytes();put(shared/'selector_contract.py',model);digest=core.sha(model);adapters=[]
    projects=[Path(n).parents[1] for n in json.loads((ROOT/'superopt-v35/shared-tooling-registration.json').read_text())['projects']]+[ROOT.parent/'486-optimization-lab']
    doc='''# Prepared selectors / Selectores preparados

Bind disk, loaded and effective images, CPU profile, local instrumentation and proof contracts separately. A shared byte-identical payload still requires an independent CPU cost decision. Compare original selector initialization versus prepared publication without re-crediting already active per-operation optimizations.

Close direct and indirect references, computed reads, code copies, external consumers, relocations, exception state, loader publication, load/unload and concurrency. Unknown and nonresident states block certification; never fault guest pages in merely to fill observations. A finite negative trace or an isolated known graph is not universal closure.

Validate actual normal and forced-relocation loads, original entrypoint/DllMain ABI, imports, attach/detach and reference counts. Retain duplicate-module limitations. Distinguish selector phase elapsed model cycles from exclusive cost and whole-module QPC timing, scheduling and cache/page effects. Keep strict media untouched.

Classify potential bytes by permissions, alignment and contiguous capacity. Prioritize same-image/same-privilege XADD and CMPXCHG before BSWAP. Ring 3 cannot adopt CLI/STI-based Ring 0 helpers. Logical unused space is not automatically a file, reservation, commitment or working-set reduction.

Each local adapter begins unqualified: no NT4 offsets, timings, frequencies or certificates are transferred. For NE/VxD, implement local segment/fixup and loader models; the generic gate does not imply PE semantics.
'''
    put(shared/'README.md',doc.encode());spec=importlib.util.spec_from_file_location('gate40',shared/'selector_contract.py');gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
    for project in projects:
        local=project/'selector-retirement-v1';code=f'''from pathlib import Path
import hashlib,importlib.util
PROJECT={project.name!r}
MODEL_SHA256={digest!r}
def assess(identity,evidence):
    if identity.get('project')!=PROJECT:raise ValueError('Foreign project identity')
    path=Path(__file__).resolve().parents[2]/'x86-selector-retirement-v1/selector_contract.py'
    if hashlib.sha256(path.read_bytes()).hexdigest()!=MODEL_SHA256:raise ValueError('Requalify changed model')
    spec=importlib.util.spec_from_file_location('local_selector_gate',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m.assess(identity,evidence)
'''
        put(local/'adapter.py',code.encode());put(local/'README.md',doc.encode());put(local/'manifest.json',(json.dumps(dict(project=project.name,model_sha256=digest,local_status='unqualified',offsets_transferred=False,frequencies_transferred=False,certificates_transferred=False,media_modified=False),indent=2)+'\n').encode())
        identity=dict(project=project.name,image_sha256='a'*64,payload_sha256='b'*64,CPU='fixture',instrumentation_sha256='c'*64);assert not gate.assess(identity,dict(identity=identity,region_bytes=680,closure={'direct':dict(status='proved',artifact_sha256='d'*64)}))['eligible']
        adapters.append(dict(project=str(project),adapter=str(local/'adapter.py'),missing_closure_fixture_rejected=True,local_OS_validation=False))
    atomic_json(OUT/'methodology-adapters.json',dict(model_sha256=digest,projects=adapters,external_messages_sent=False,media_modified=False))
    print('Selectors inventoried',len(rows),'local adapters',len(adapters),'certified space remains zero',flush=True)
if __name__=='__main__':main()
