"""Read-only extended checkpoints; only previously unrun experimental disks updated."""
from run_selector_v40 import *
import run_selector_v40 as old

def prepare_existing(cpu,variant):
    folder=OUT/'windows'/(cpu+'-'+variant);vm=folder/'vm'
    assert not (folder/'reports/run/result.json').exists(),'A tested VM must not be reused'
    assert not (folder/'extended-prepared.json').exists()
    fs=FAT16(vm/'disk-cas-lab.img');before=core.sha(fs.content('/WINNT/SYSTEM32/NT4PERF.DLL'));fs.close()
    prep.VM=vm;prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes())
    if (LAB/'U40LOAD.EXE').exists():prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/U40LOAD.EXE',(LAB/'U40LOAD.EXE').read_bytes())
    repaired=os.environ.get('NT4_LOADER40_REPAIR')=='1'
    if repaired:
        for name in ['U40OLD.DLL','U40PERF.DLL','U40BAD.DLL']:prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/'+name,(OUT/'loader-lab-r2'/name).read_bytes())
    put(folder/'extended-requested.cfg',(vm/'86box.cfg').read_bytes())
    fs=FAT16(vm/'disk-cas-lab.img');inventory=json.loads((OUT/'eleven-selector-inventory.json').read_text());mapping={m['module']:m for m in json.loads((ROOT/'superopt-v34/baseline-mappings.json').read_text())['mappings']};points=[];modules=[]
    for prior_report in sorted((OUT/'windows').glob('*/windows-result.json'),key=lambda f:f.stat().st_mtime):
        prior0=json.loads(prior_report.read_text())
        if prior0.get('CPU_requested')!=cpu:continue
        for loaded in prior0.get('loaded_kernel_modules',[])+prior0.get('loaded_user_modules',[]):
            mapping[loaded['module']]=dict(base=loaded['base'],observation_artifact=str(prior_report),observation_sha256=core.sha(prior_report.read_bytes()))
    def point(name,base,at,data,role,**kw):
        assert data and len(data)<=16
        points.append(dict(image=name,base=base,rva=at,pc=base+at,bytes=data.hex(),role=role,**kw))
    for item in inventory['rows']:
        name=item['module'];runtime=name.removeprefix('up-');paths=[p for p in fs.files if p.rsplit('/',1)[-1].lower()==runtime]
        manifest=ROOT/'maxperf-v30/revision2/profile386/full'/(name+'.json');m=json.loads(manifest.read_text())
        if len(paths)!=1:modules.append(dict(module=name,status='file-absent-or-ambiguous',paths=paths));continue
        raw=fs.content(paths[0]);digest=core.sha(raw);performance=name=='user32.dll' and variant.split('-r')[0]=='performance'
        p=pefile.PE(data=raw);local_span_attestation=False
        if digest!=item['image_sha256'] and not performance:
            original=pefile.PE(data=(ROOT/'maxperf-v30/revision2/profile386/full'/name).read_bytes());start=m['state_rva'];length=m['entry_rva']+m['stub_size']-start
            local_span_attestation=p.get_data(start,length)==original.get_data(start,length) and all(p.get_data(s['rva'],len(bytes.fromhex(s['original']))).hex()==s['original'] for s in m['early_rows'])
            if not local_span_attestation:modules.append(dict(module=name,status='installed-image-hash-does-not-match-this-selector',installed_sha256=digest,manifest_image_sha256=item['image_sha256']));continue
        base=mapping.get(runtime,{}).get('base',p.OPTIONAL_HEADER.ImageBase);image=prof.rebased(p,base)
        for i in instructions(image[m['entry_rva']:m['entry_rva']+m['stub_size']]):
            point(name,base,m['entry_rva']+i.address,bytes(i.bytes),'selector',asm=i.mnemonic+' '+i.op_str,source_sha256=digest)
        finish=m.get('original_entry_rva')
        if m.get('hook'):
            finish=m['hook']['rva']+len(bytes.fromhex(m['hook']['original']));expected=image[finish:finish+8]
        else:expected=image[finish:finish+8] if finish else b''
        if finish and expected:point(name,base,finish,expected[:8],'original-entry',source_sha256=digest)
        if name=='user32.dll':
            for site in m['early_rows']:
                for tag,hexbytes in [('original',site['original']),('specialized',site['replacement'])]:
                    point(name,base,site['rva'],bytes.fromhex(hexbytes),'operation-'+tag,source_sha256=digest)
            for tag,hexbytes in [('original','8bc76bc0066bff0583c004'),('effective386','8bc76bc0068d3cbf83c004'),('noimul','8d047f01c08d3cbf83c004')]:
                point(name,base,0x222fc,bytes.fromhex(hexbytes),'whole-window-'+tag,source_sha256=digest)
        modules.append(dict(module=name,status='configured-not-yet-observed',guest_path=paths[0],image_sha256=digest,base=base,base_source=mapping.get(runtime,{}).get('observation_artifact','historical mapping or PE preference; only exact-byte hits accepted'),entry=m['entry_rva'],finish=finish,performance=performance,full_loaded_identity_attested=False,local_initializer_span_and_sites_verified_despite_other_image_changes=local_span_attestation,PE_entrypoint=p.OPTIONAL_HEADER.AddressOfEntryPoint,original_hook_replayed_instruction_cost_included=bool(m.get('hook'))))
    # Preserve existing USER32 alias probes for comparability.
    prior=json.loads((folder/'clock-points.json').read_text())['points']
    if repaired:
        repaired_images={}
        for image_name in {q['image'] for q in prior if q['image']!='system'}:
            raw0=(OUT/'loader-lab-r2'/image_name).read_bytes();repaired_images[image_name]=(pefile.PE(data=raw0),core.sha(raw0))
        for point0 in prior:
            if point0['image']=='system':continue
            q0,digest0=repaired_images[point0['image']];assert q0.get_data(point0['rva'],len(bytes.fromhex(point0['bytes']))).hex()==point0['bytes'];point0['source_sha256']=digest0;point0['repaired_import_serialization']=True
    points.extend(p for p in prior if p['image']!='system')
    nt=fs.content('/WINNT/SYSTEM32/NTDLL.DLL');p=pefile.PE(data=nt);base=p.OPTIONAL_HEADER.ImageBase;exception_pc=None
    for exp in p.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name==b'RtlDispatchException':
            exception_pc=base+exp.address;point('ntdll-exception',base,exp.address,p.get_data(exp.address,8),'exception-record')
    if exception_pc is None:
        exp=next(e for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KiUserExceptionDispatcher')
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);seq=list(md.disasm(p.get_data(exp.address,64),0));call=next(i for i in seq if i.mnemonic=='call')
        assert bytes(call.bytes)[0]==0xe8 and call.size==5
        target=exp.address+call.address+5+struct.unpack('<i',bytes(call.bytes)[1:])[0]
        exception_pc=base+target;point('ntdll-exception',base,target,p.get_data(target,8),'exception-record',evidence=dict(dispatcher_export=exp.address,first_direct_call=exp.address+call.address,dispatcher_bytes=p.get_data(exp.address,call.address+5).hex()))
    fs.close();assert len(points)<=2048 and exception_pc,(len(points),exception_pc)
    put(folder/'clock-all.txt',''.join(f"{p['pc']:x} {n:x} {p['bytes']}\n" for n,p in enumerate(points)).encode())
    atomic_json(folder/'clock-all.json',dict(points=points,modules=modules,exception_pc=exception_pc,unknowns_not_zero=True))
    atomic_json(folder/'extended-prepared.json',dict(before_diagnostic_sha256=before,after_diagnostic_sha256=core.sha((LAB/'NT4PERF.DLL').read_bytes()),only_previously_unrun_experimental_clone_modified=True,repaired_loader_fixtures=repaired,points=len(points),requested_config_sha256=core.sha((folder/'extended-requested.cfg').read_bytes())))
    print('Extended invisible probe prepared',cpu,variant,len(points),flush=True)

def run_extended(cpu,variant,diagnostic=False):
    folder=OUT/'windows'/(cpu+'-'+variant);vm=folder/'vm';assert not (folder/'reports/run/result.json').exists()
    exe=OUT/('observer-exceptions' if diagnostic else 'observer')/'86Box.exe';metadata=json.loads((folder/'clock-all.json').read_text())
    if not diagnostic:
        c=json.loads((OUT/'CPU-qualification-complete.json').read_text());assert c['passed'] and all(r['observed']['engine_sha256']==core.sha(exe.read_bytes()) for r in c['rows'])
    os.environ['NT4_SELECTOR40_CFG']=str(folder/'clock-all.txt');os.environ['NT4_PROFILE_V32_CFG']=str(folder/'retire.txt');os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');os.environ['NT4_EXCEPTION40_PC']=hex(metadata['exception_pc']);prof.RUNTIME=folder
    launch=prof.setup(vm,exe);sys.argv=[sys.argv[0],'run','1500']
    launch(vm_dir=vm,summary_fn=old.summary,first_capture_seconds=60,post_logon_seconds=1500,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'] and r.get('expanded_workload',{}).get('pulse',0)>= (40 if diagnostic else 400),cpu_label=cpu+'-'+variant+'-v40-extended')
    r=json.loads((folder/'reports/run/result.json').read_text());r.update(instrumentation_sha256=core.sha(exe.read_bytes()),CPU_requested=cpu,diagnostic_engine=diagnostic,clock_cost_qualified=not diagnostic,checkpoint_metadata='clock-all.json')
    put(folder/'extended-effective.cfg',(vm/'86box.cfg').read_bytes());atomic_json(folder/'windows-result.json',r)
    print('Extended run finished',cpu,variant,r.get('expanded_workload'),flush=True)

if __name__=='__main__':
    action=sys.argv[1];cpu=sys.argv[2];variant=sys.argv[3]
    if action=='prepare':prepare_existing(cpu,variant)
    else:run_extended(cpu,variant,action=='diagnose')
