def main():
    LAB.mkdir(exist_ok=True);assert not (LAB/'result.json').exists();b.BENCH=LAB/'rom';b.PROFILES=PROFILES;b.CASES=[];b.build();results=[];exe=OUT/'observer/86Box.exe'
    code='''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;mov [0x80008],edx;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;call clock;mov [0x80010],eax;
    begin:mov ecx,10000;mov eax,1;loop1:add eax,1;dec ecx;jnz loop1;
    end:nop;call clock;mov edx,[0x80010];sub edx,eax;and edx,65535;mov [0x80014],edx;
    mov esp,0x90000000;missing:nop;mov esp,0x90000;
    mov ecx,3000000;flushloop:dec ecx;jnz flushloop;mov dword ptr [0x80000],0x40c0d00d;stop:hlt;jmp stop;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;'''
    raw=core.assemble(code,0x10000);begin=raw.index(bytes.fromhex('b910270000b801000000'))+0x10000;end=next(i.address+0x10000 for i in instructions(raw) if i.mnemonic=='nop');missing=raw.index(bytes.fromhex('bc0000009090'))+0x10000+5;flush=raw.index(bytes.fromhex('b9c0c62d00'))+0x10000+5
    payload=bytearray(raw);payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    signatures=[0x308,0x433,0x483,0x4e0,0x4e0]
    for cpu,signature in zip(PROFILES,signatures):
        vm=b.BENCH/cpu['name'];video=vm/'roms/video'
        if not video.exists():shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms/video',video)
        file=next((vm/'roms/machines'/cpu['machine']).glob('*.bin'));rom=bytearray(file.read_bytes()[:65536]);rom[0x1000:0x1000+len(payload)]=payload
        if cpu['machine']=='4dps':file=file.parent/'4DPS172G.BIN'
        file.write_bytes(bytes(rom) if cpu['machine']=='asus386' else bytes(rom)*2)
        cfg=LAB/(cpu['name']+'.txt');cfg.write_text(''.join(f'{pc:x} {n:x} {raw[pc-0x10000:pc-0x10000+1].hex()}\n' for n,pc in enumerate([begin,end,missing]+[i.address+0x10000 for i in instructions(raw) if begin<=i.address+0x10000<end and i.mnemonic in ['add','dec','jne']])))
        retire=p.config(LAB/(cpu['name']+'-retire.txt'),[dict(pc=flush,expected='49')]);os.environ['NT4_SELECTOR40_CFG']=str(cfg);os.environ['NT4_PROFILE_V32_CFG']=str(retire);p.RUNTIME=LAB/('run-'+cpu['name']);launch=p.setup(vm,exe);sys.argv=[sys.argv[0],'calibrate','120']
        def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]),signature=struct.unpack_from('<I',data,0x80008)[0],ticks=struct.unpack_from('<I',data,0x80014)[0])
        before_config=LAB/(cpu['name']+'.before.cfg');put(before_config,(vm/'86box.cfg').read_bytes())
        launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x40c0d00d',cpu_label=cpu['name'])
        report=json.loads((p.RUNTIME/'reports/calibrate/result.json').read_text());assert report['marker']=='0x40c0d00d' and report['signature']==signature and report['invisible'] and report['private_desktop_never_activated']
        traces=[]
        for f in LAB.glob(cfg.name+'.clock.*.jsonl'):
            chunks=[json.loads(l) for l in f.read_text().splitlines()];traces.append(next(c for c in reversed(chunks) if c['epoch']==c['end_epoch']))
        assert len(traces)==1;trace=traces[0];assert trace['overflow']==trace['mismatch']==trace['unreadable']==0;all_events=trace['events'];events=[e for e in all_events if e['id']<3];assert [e['id'] for e in events]==[0,1,2] and events[2]['stack'] is None
        cycles=events[1]['tick']-events[0]['tick'];pit=report['ticks']*cpu['speed']/1193182;assert cycles>0 and abs(cycles-pit)<max(250,pit*.02),(cpu,cycles,pit)
        import re
        active=(vm/'86box.cfg').read_text();speed=int(re.search(r'(?m)^cpu_speed = (\d+)',active)[1]);assert speed==cpu['speed']
        after_config=LAB/(cpu['name']+'.after.cfg');put(after_config,(vm/'86box.cfg').read_bytes())
        results.append(dict(CPU=cpu,config_before=dict(path=str(before_config),sha256=core.sha(before_config.read_bytes())),config_after=dict(path=str(after_config),sha256=core.sha(after_config.read_bytes())),actual_saved_speed=speed,active_configuration_sha256=core.sha(active.encode()),CPU_override=False,cycles=cycles,PIT_cycles_including_clock_edges=pit,error_fraction=abs(cycles-pit)/pit,unreadable_stack_preserved_as_null=True,report=report,trace=trace,ROM_sha256=core.sha(file.read_bytes())))
    atomic_json(LAB/'result.json',dict(passed=True,exe_sha256=core.sha(exe.read_bytes()),rows=results,no_guest_fault_injected=True,clock_source='86Box model tsc at dispatch boundary; calibrated against PIT',maximum_allowed_fraction=.02,minimum_absolute_edge_allowance=250));print('Five CPU clock calibrations passed; unknown stack remains null',flush=True)
