"""Independent 386/486 ROM checks for load/effective layers and writer attribution."""
from superopt_v37 import ROOT,atomic_json,core,instructions
import boolean_bench_v24 as b,profile_superopt_v34 as p
import json,os,shutil,struct,sys
TAG=os.environ.get('NT4_LAYERS38_TAG','');assert TAG in ['', '-r2']
OUT=ROOT/'superopt-v38';LAB=OUT/('layer-calibration'+TAG)
OLD='8bc76bc0066bff0583c004';NEW='8bc76bc0068d3cbf83c004'

def main():
    assert not LAB.exists(),'Keep prior calibration evidence and use a new revision'
    LAB.mkdir();b.BENCH=LAB/'rom';b.PROFILES=b.PROFILES[:2];b.CASES=[];b.build()
    code='''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;
    mov [0x80008],edx;mov dword ptr [0x80010],0;lea esi,[original];mov edi,0x30000;mov ecx,12;rep movsb;
    mov edi,2;mov eax,0x30000;call eax;call selector;
    mov edi,2;mov eax,0x30000;call eax;
    mov ecx,3000000;flushloop:nop;dec ecx;jnz flushloop;mov dword ptr [0x80000],0x38c0d00d;stop:hlt;jmp stop;
    selector:pushfd;pushad;pushfd;pop eax;mov edx,eax;xor eax,0x40000;push eax;popfd;pushfd;pop eax;xor eax,edx;and eax,0x40000;push edx;popfd;test eax,eax;jnz native;
    compatible:cld;lea esi,[replacement];mov edi,0x30005;mov ecx,3;rep movsb;mov dword ptr [0x80010],1;jmp finished;
    native:mov dword ptr [0x80010],2;
    finished:popad;popfd;ret;
    original:.byte '''+','.join(map(str,bytes.fromhex(OLD+'c3')))+';replacement:.byte 0x8d,0x3c,0xbf;'
    raw=core.assemble(code,0x10000);ii=instructions(raw);entry=next(i for i in ii if i.mnemonic=='pushfd' and i.address>100).address+0x10000
    # Locate labels by exact machine-code signatures, not a guessed offset.
    entry=0x10000+raw.index(bytes.fromhex('9c609c58'));compat=0x10000+raw.index(bytes.fromhex('fc8d35'),entry-0x10000);native=0x10000+raw.index(bytes.fromhex('c7051000080002000000'));finish=0x10000+raw.index(bytes.fromhex('619dc3'));writer=next(i.address+0x10000 for i in ii if i.address+0x10000>compat and bytes(i.bytes)==bytes.fromhex('f3a4'));flush=next(i.address+0x10000 for i in ii if i.mnemonic=='nop')
    payload=bytearray(raw);payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    results=[];exe=OUT/('observer'+TAG)/'86Box.exe'
    for cpu in b.PROFILES:
        vm=b.BENCH/cpu['name'];shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms/video',vm/'roms/video')
        file=next((vm/'roms/machines'/cpu['machine']).glob('*.bin'));rom=bytearray(file.read_bytes()[:65536]);rom[0x1000:0x1000+len(payload)]=payload;file.write_bytes(bytes(rom) if cpu['machine']=='asus386' else bytes(rom)*2)
        sig=lambda pc,n:raw[pc-0x10000:pc-0x10000+n].hex()
        config=LAB/(cpu['name']+'.txt');config.write_text(f'0 30000 11 {entry:x} {writer:x} {compat:x} {native:x} {finish:x} 80010 {OLD} {sig(entry,8)} {sig(writer,2)} {sig(compat,8)} {sig(native,8)} {sig(finish,3)}\n')
        if TAG:
            with config.open('a') as f:f.write(f'1 90000000 1 {entry:x} {writer:x} {compat:x} {native:x} {finish:x} 80010 00 {sig(entry,8)} {sig(writer,2)} {sig(compat,8)} {sig(native,8)} {sig(finish,3)}\n')
        retire=p.config(LAB/(cpu['name']+'-retire.txt'),[dict(pc=flush,expected='90')]);os.environ['NT4_PROFILE_V32_CFG']=str(retire);os.environ['NT4_LAYERS38_CFG']=str(config)
        for name in ['NT4_OBSERVER37_CFG','NT4_OBSERVER37_RANGES','NT4_OBSERVER37_COOKIE']:os.environ.pop(name,None)
        p.RUNTIME=LAB/('runtime-'+cpu['name']);launch=p.setup(vm,exe);label='v38-layers-'+cpu['name'];sys.argv=[sys.argv[0],label,'120']
        def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]),cpu_signature=hex(struct.unpack_from('<I',data,0x80008)[0]),state=struct.unpack_from('<I',data,0x80010)[0],effective=data[0x30000:0x3000b].hex())
        launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x38c0d00d',cpu_label=cpu['name'])
        report=json.loads((p.RUNTIME/'reports'/label/'result.json').read_text());assert report['marker']=='0x38c0d00d' and report['invisible'] and report['private_desktop_never_activated']
        chunks=[]
        for f in LAB.glob(config.name+'.layers.*.jsonl'):
            rs=[json.loads(line) for line in f.read_text().splitlines()];chunks.append(next(r for r in reversed(rs) if r['epoch']==r['end_epoch']))
        assert len(chunks)==1;chunk=chunks[0];assert not any(chunk[k] for k in ['mismatch','overflow']);assert chunk['unreadable']==(3 if TAG else 0);events=chunk['events'];variants=chunk['variants'];compatible=cpu['name']=='am386-dx40'
        if TAG:
            missing=[e for e in events if e['id']==1];assert sorted(e['phase'] for e in missing)==[1,3 if compatible else 4,5];assert all(not e['before_readable'] and e['before'] is None and e['after'] is None for e in missing)
        assert report['state']==(1 if compatible else 2) and report['effective']==(NEW if compatible else OLD)
        assert any(e['phase']==1 and e['before']==OLD for e in events)
        transitions=[e for e in events if e['phase']==2];assert len(transitions)==int(compatible)
        if compatible:assert transitions[0]['pc']==writer and transitions[0]['before']==OLD and transitions[0]['after']==NEW and transitions[0]['copied']==3 and not transitions[0]['aborted']
        assert any(e['phase']==(3 if compatible else 4) for e in events)
        assert sorted((v['state'],v['bytes'],v['hits'],v['aborted']) for v in variants)==[(0,OLD,1,0),(1 if compatible else 2,NEW if compatible else OLD,1,0)]
        results.append(dict(CPU=cpu['name'],report=report,events=events,variants=variants,ROM_sha256=core.sha(file.read_bytes())))
    atomic_json(LAB/'result.json',dict(passed=True,exe_sha256=core.sha(exe.read_bytes()),source=code,results=results,CPU_conditions_observed=True,original_disk_payload=OLD,unknown_writers_not_certified=True,unreadable_span_preserves_control_event=bool(TAG),no_guest_page_fault_injected=True))
    # The inherited v37 observation frontend is independently rerun, not assumed.
    import calibrate_observer_v37 as c
    c.OUT=OUT;c.LAB=OUT/('observer-calibration'+TAG)
    if TAG:
        import inspect
        source=inspect.getsource(c.main).replace("OUT/'observer/86Box.exe'","OUT/'observer-r2/86Box.exe'")
        exec(compile(source,'<v38 r2 read-observer calibration>','exec'),c.__dict__)
    c.main()
    print('Layer calibration PASS: 386 transition, native 486 retention, distinct variant counters',flush=True)
if __name__=='__main__':main()
