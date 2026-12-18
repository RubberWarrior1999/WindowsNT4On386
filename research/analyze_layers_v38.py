"""Three image layers, runtime writers, measured baselines and shared-selector audit."""
from superopt_v37 import ROOT,atomic_json,core,STORE,decode_lite
from image_layers_v38 import Identity,Layers,selector_retirement
from pathlib import Path
import json,struct,statistics,sys,os
OUT=ROOT/'superopt-v38'
TAG=os.environ.get('NT4_LAYERS38_TAG','');assert TAG in ['', '-r2']
OLD='8bc76bc0066bff0583c004';EFFECTIVE='8bc76bc0068d3cbf83c004';NEW='8d047f01c08d3cbf83c004'

def timing():
    boots=[json.loads((OUT/('USER32-timing'+suffix+'.json')).read_text()) for suffix in ['', '-rep2']];assert all(b['passed'] and b['samples']==400 for b in boots);rows=[]
    for cpu in sorted({r['CPU'] for r in boots[0]['results']}):
        for old,label in [(OLD,'original'),(EFFECTIVE,'effective386')]:
            rs=[r for b in boots for r in b['results'] if r['CPU']==cpu and r['old']==old];assert len(rs)==10 and all(r['new']==NEW for r in rs)
            rows.append(dict(CPU=cpu,baseline=label,old=old,new=NEW,old_bytes=11,new_bytes=11,seeds=sorted({r['EDI_seed'] for r in rs}),cycles_saved_low=min(r['savings_low'] for r in rs),cycles_saved_high=max(r['savings_high'] for r in rs),median_cycles_saved=statistics.median(r['cycles_saved'] for r in rs),benefit_reproducible=all(min(r['old_ticks'])-max(r['new_ticks'])>=3 for r in rs),applies_to_actual_CPU_profile=label=='original' or cpu=='am386-dx40',foreign_CPU_effective386_is_only_a_counterfactual_baseline=label=='effective386' and cpu!='am386-dx40'))
    atomic_json(OUT/'timing-comparison.json',dict(passed=True,samples=800,independent_boots=2,seed_register='EDI',rows=rows,Windows_speedup_measured=False,physical_hardware_measured=False,old_baselines_not_conflated=True))
    print([(r['CPU'],r['baseline'],round(r['cycles_saved_low'],3)) for r in rows],flush=True)

def occupancy():
    path=ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json';m=json.loads(path.read_text());raw=(OUT/'loaded-payloads/user32.dll').read_bytes();pe,d,protected,reach=decode_lite(raw);assert core.sha(raw)==m['output_sha256'];pages=[];table=m['table_rva'];seen=set();consumers=[]
    while table:
        assert table not in seen;seen.add(table);page,count,nxt=struct.unpack('<III',pe.get_data(table,12));entries=[]
        for j in range(count):
            at=table+12+24*j;rva,n=struct.unpack('<II',pe.get_data(at,8));data=pe.get_data(at+8,n);entry=dict(id=rva,rva=rva,record_rva=at,record_bytes=24,replacement=data.hex(),length=n,source_manifest_verified=any(r['rva']==rva and r['replacement']==data.hex() for r in m['early_rows']));assert entry['source_manifest_verified'];entries.append(entry);consumers.append(entry)
        pages.append(dict(rva=table,target_page=page,count=count,next_page_record=nxt,header_bytes=12,entries=entries));table=nxt
    assert len(consumers)==7 and len(pages)==4
    target=next(c for c in consumers if c['rva']==0x22301);page=next(p for p in pages if target in p['entries']);span=(0x222fc,0x22307);direct=[];relocs=[];literals=[]
    for at in sorted(reach):
        i=d[at]
        if i.mnemonic.startswith(('j','call','loop')) and i.operands and i.operands[0].type==2 and span[0]<i.operands[0].imm<span[1]:direct.append(dict(source=at,target=i.operands[0].imm,asm=i.mnemonic+' '+i.op_str))
    for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type and span[0]<=e.rva<span[1]:relocs.append(dict(rva=e.rva,type=e.type))
    # Literal scans are candidates only; values are not treated as code refs.
    for target_rva in [m['entry_rva'],m['state_rva'],m['table_rva'],target['record_rva'],0x222fc,0x222fe,0x22301]:
        for value_kind,value in [('RVA',target_rva),('preferredVA',pe.OPTIONAL_HEADER.ImageBase+target_rva)]:
            needle=struct.pack('<I',value);pos=0;offsets=[]
            while True:
                found=raw.find(needle,pos)
                if found<0:break
                offsets.append(found);pos=found+1
            if offsets:literals.append(dict(target=target_rva,kind=value_kind,file_offsets=offsets))
    blockers=['all indirect/shared entries not closed','all data readers/copy/template consumers not closed','other modules and physical aliases not instrumented','native CPU routes must retain their independently selected original code','permissions/COW/exception paths of a rebuilt table not revalidated','potential free slot has no complete ownership certificate']
    retirement=selector_retirement(consumers,{0x22301},blockers)
    atomic_json(OUT/'selector-occupancy.json',dict(module='user32.dll',source_sha256=core.sha(raw),state=dict(rva=m['state_rva'],reserved_bytes=64,status='active shared initialization state'),table=dict(rva=m['table_rva'],header_bytes=48,record_bytes=168,used_bytes=216,reserved_before_entry=m['entry_rva']-m['table_rva'],pages=pages),body=dict(entry=m['entry_rva'],bytes=m['stub_size'],original_entry=m['original_entry_rva'],status='active shared body; six remaining consumers',PE_entrypoint_is_a_reference=pe.OPTIONAL_HEADER.AddressOfEntryPoint==m['entry_rva']),
        proposed_direct_window=dict(rva=0x222fc,original=OLD,effective386=EFFECTIVE,new=NEW,file_offset=pe.get_offset_from_rva(0x222fc),bytes_saved=0,changed_internal_instruction_boundary={'original_second':0x222fe,'new_second':0x222ff},existing_patch_subspan_remains_at_same_RVA=True),
        target_record=target,target_page_remaining_entries=len(page['entries'])-1,logical_capacity_if_record_removed=24,body_bytes_freed=0,certified_reusable_bytes=0,file_size_reduction=0,retirement=retirement,direct_interior_branch_candidates=direct,relocations_in_window=relocs,literal_reference_candidates=literals,table_and_helper_not_modified=True,no_direct_binary_integrated=True))
    print('Shared selector remains: 6 consumers; 24 potential table bytes, 0 certified free bytes',flush=True)

def runtime():
    profile=json.loads((OUT/('frequency-profile-layers'+TAG+'.json')).read_text());report=json.loads(Path(profile['source_report']).read_text());cfg=json.loads((OUT/'layer-config.json').read_text());cal=json.loads((OUT/('layer-calibration'+TAG)/'result.json').read_text());exe=OUT/('observer'+TAG)/'86Box.exe'
    assert cal['passed'] and cal['exe_sha256']==core.sha(exe.read_bytes())==report['exe_sha256'];assert profile['workload_completed'] and report['private_desktop_never_activated'];cr3=report['expanded_workload']['CR3'];chunks=[]
    assert core.sha((OUT/'loaded-payloads/user32.dll').read_bytes())==cfg['file_sha256']
    assert any(m['module']=='user32.dll' and m['base']==cfg['base'] for m in report['loaded_user_modules'])
    from verify_runtime_v17 import PresentCapture
    capture=PresentCapture.__new__(PresentCapture);capture.data=(Path(profile['source_report']).parent/'guest-ram.bin').read_bytes();capture.base=int(report['kernel_base'],16)
    stub=bytes.fromhex(cfg['selector']['stub_bytes']);actual_stub=capture.read(cfg['base']+cfg['selector']['entry'],len(stub),cr3);assert actual_stub==stub
    initializer_state=list(struct.unpack('<9I',capture.read(cfg['base']+cfg['selector']['state'],36,cr3)));assert initializer_state[0]==1 and initializer_state[1]==0 and initializer_state[2]==7 and initializer_state[3]==0
    for file in OUT.glob('byte-layers'+TAG+'.txt.layers.*.jsonl'):
        complete=[]
        for line in file.read_text().splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('epoch')==r.get('end_epoch'):complete.append(r)
        if complete:chunks.append(dict(path=str(file),sha256=core.sha(file.read_bytes()),last=complete[-1]))
    assert len(chunks)==1;chunk=chunks[0]['last'];events=[e for e in chunk['events'] if e['cr3']==cr3];variants=[v for v in chunk['variants'] if v['cr3']==cr3];assert not chunk['overflow'] and not chunk['mismatch']
    metadata=dict(module=cfg['module'],CPU_profile='am386-dx40',condition='compatible label observed after existing AC/ID/family selection',selector_manifest_sha256=cfg['selector']['manifest_sha256'],events=[e for e in events if e['phase'] in [3,4]])
    assert any(e['phase']==3 for e in events) and not any(e['phase']==4 for e in events);condition=STORE.publish(json.dumps(metadata,sort_keys=True).encode());results=[]
    identity=Identity('nt4-386-audit',cfg['module'],cfg['file_sha256'],'am386-dx40',condition['sha256'],core.sha(exe.read_bytes()),core.sha((ROOT/'superopt-v37/workload-lab/NT4PERF.DLL').read_bytes()),pname:=Path(profile['source_report']).parent.name,'observed-CR3-'+hex(cr3),cfg['base'],32)
    for t in cfg['targets']:
        es=[e for e in events if e['id']==t['id']];vs=[v for v in variants if v['id']==t['id']]
        initial=next(e for e in es if e['phase']==1 and e['state']==0)
        loaded=initial if initial['before'] is not None else next(e for e in es if e['phase']==2 and e['before'] is not None)
        assert loaded['before']==t['expected_loaded_after_relocations']
        model=Layers('nt4-386-audit',identity,t['rva'],bytes.fromhex(t['original_on_disk']),bytes.fromhex(loaded['before']),dict(source=chunks[0]['path'],sequence=loaded['sequence'],selector_state=0,initial_selector_entry_readable=initial['before'] is not None,phase='selector-entry' if loaded is initial else 'before-target-mutation',initial_unreadable_event_retained=initial))
        pending=[]
        for e in sorted((e for e in es if e['phase']==2),key=lambda e:e['sequence']):
            assert e['pc']==cfg['base']+cfg['selector']['writer']
            if e['aborted'] or e['before'] is None or e['after'] is None:
                retry=next((q for q in es if q['phase']==2 and q['sequence']>e['sequence'] and q['pc']==e['pc'] and q['source']==e['source'] and q['destination']==e['destination'] and not q['aborted'] and q['before'] is not None and q['after'] is not None),None)
                pending.append(dict(event=e,completed_retry_sequence=retry['sequence'] if retry else None,exception_vector_not_recorded=True,COW_not_inferred_from_abort=True));continue
            model.transition(bytes.fromhex(e['before']),bytes.fromhex(e['after']),writer_pc=e['pc'],writer_bytes=bytes.fromhex('f3a4'),cpu_condition=metadata['condition'],sequence=e['sequence'],source=e['source'],aborted=e['aborted'],evidence=dict(trace=chunks[0]['path'],destination=e['destination'],copied=e['copied']))
        for v in vs:model.count(bytes.fromhex(v['bytes']),attempts=v['attempts'],retired=v['hits'],aborted=v['aborted'],observed_phase={0:'before-selector',1:'compatible',2:'native'}.get(v['state'],'unknown'),attestation_evidence=dict(trace=chunks[0]['path'],state=v['state']))
        result=model.export();result['pending_or_faulted_write_attempts']=pending;results.append(result)
    first=results[0];assert first['disk']==OLD and first['loaded']==OLD and any(e['after']==EFFECTIVE for e in first['transitions']);hits=sum(v['retired'] for v in first['variants'].values() if v['effective']==EFFECTIVE and v['phase']=='compatible')
    matched=next(t for t in profile['targets'] if t['kind']=='arithmetic-window-runtime');assert hits==matched['hits'] and matched['frequency_eligible']
    atomic_json(OUT/('image-layer-results'+TAG+'.json'),dict(passed=True,source_report=profile['source_report'],CPU_condition_evidence=condition,sources=chunks,watched_layers=results,USER32_effective_hits=hits,initializer_state=initializer_state,post_workload_stub_readback_sha256=core.sha(actual_stub),post_readback_is_not_a_universal_execution_time_attestation=True,unknown_reader_references_block_certification=True,full_image_dump=False,process_interval_not_universal_process_lifetime=True,no_OS_patch_added=True))
    print('Layered USER32 verified',hits,'effective executions; responsible writer',hex(cfg['selector']['writer']),flush=True)

if __name__=='__main__':{'timing':timing,'occupancy':occupancy,'runtime':runtime}[sys.argv[1]]()
