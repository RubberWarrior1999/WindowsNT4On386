"""Private experimental cohort runner. No v40 artifacts or active media writes."""
from v41_common import *
import run_selector_v40 as old,profile_superopt_v34 as prof,inspect,sys,subprocess,math
from repair_loader_fixtures_v40 import raw_rebase
from calibrate_direct_cpu_v40 import Reader
from prepare_selector_v39 import instructions
LAB=OUT/'workload-lab-r3'

def assets():
    original=(ROOT/'superopt-v38/loaded-payloads/user32.dll').read_bytes();prepared=(OUT/'profiles/am386-dx40/user32.dll').read_bytes();rows=[]
    for name,raw in [('U40OLD.DLL',original),('U40PERF.DLL',prepared)]:
        data=raw_rebase(raw,0x62000000);f=OUT/'loader-lab'/name;put(f,data);rows.append(dict(name=name,path=str(f),preferred_base=0x62000000,sha256=sha(f)))
    put(OUT/'loader-lab/U40BAD.DLL',b'MZ'+bytes(126));put(OUT/'loader-fixtures.json',(json.dumps(dict(images=rows),indent=2)+'\n').encode())
    for cpu in PROFILES:put(OUT/'profiles'/cpu['name']/'user32-performance.candidate.bin',(OUT/'profiles'/cpu['name']/'user32.dll').read_bytes())

def bind():
    old.OUT=OUT;old.LAB=LAB
    # v41 uses clock-all exclusively; avoid decoding a removed selector body as
    # instructions when the optional compact USER32 image places .reloc there.
    def unused_clock(folder,system):
        f=folder/'clock-points.txt';put(f,b'');put(folder/'clock-points.json',b'{"points":[],"replaced_by":"clock-all.json"}\n');return f
    old.config_clock=unused_clock

def specialize(raw,m,cpu):
    p=pefile.PE(data=raw);b=bytearray(raw);changes=[]
    def replace(at,expected,replacement):
        off=p.get_offset_from_rva(at);assert bytes(b[off:off+len(expected)])==expected,(hex(at),'local bytes differ')
        assert not any(x<at+len(expected) and at<x+4 for x,t in relocations(p));b[off:off+len(expected)]=replacement;changes.append(dict(rva=at,offset=off,old=expected.hex(),new=replacement.hex()))
    assert p.get_data(m['entry_rva'],m['stub_size'])==pefile.PE(data=(ROOT/'maxperf-v30/revision2/profile386/full'/m['module']).read_bytes()).get_data(m['entry_rva'],m['stub_size'])
    for site in m['early_rows']:
        expected=bytes.fromhex(site['original']);assert p.get_data(site['rva'],len(expected))==expected
        if cpu=='am386-dx40':replace(site['rva'],expected,bytes.fromhex(site['replacement']))
    if m.get('hook'):
        h=m['hook'];original=bytes.fromhex(h['original']);replace(h['rva'],p.get_data(h['rva'],len(original)),original)
    else:
        assert p.OPTIONAL_HEADER.AddressOfEntryPoint==m['entry_rva'];off=p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint');struct.pack_into('<I',b,off,m['original_entry_rva'])
    return checksum(b),changes

def prepare(cpu,arm,rep):
    assets();bind();variant='selector' if arm=='A' else 'performance';tag='-v41-'+arm+str(rep);old.TAG=tag;old.prepare(cpu,variant)
    folder=OUT/'windows'/(cpu+'-'+variant+tag);vm=folder/'vm';old.prep.VM=vm;old.prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/U40LOAD.EXE',(LAB/'U40LOAD.EXE').read_bytes())
    fs=old.FAT16(vm/'disk-cas-lab.img');contents={p:fs.content(p) for p in fs.files if p.endswith(('.DLL','.SYS','.EXE'))};fs.close();modules=[];inventory=read(V40/'eleven-selector-inventory.json')['rows']
    base_map={r['module']:r['base'] for r in read(ROOT/'superopt-v34/baseline-mappings.json')['mappings']}
    for result in sorted((V40/'windows').glob('*/windows-result.json'),key=lambda p:p.stat().st_mtime):
        rr=read(result)
        if rr['CPU_requested']==cpu:
            for r in rr.get('loaded_kernel_modules',[])+rr.get('loaded_user_modules',[]):base_map[r['module']]=r['base']
    points=[]
    for item in inventory:
        name=item['module'];actual_name=name.removeprefix('up-');paths=[p for p in contents if p.rsplit('/',1)[-1].lower()==actual_name]
        if len(paths)!=1 or name=='win32k.sys':modules.append(dict(module=name,status='ABSENT_OR_OTHER_KERNEL_VARIANT',paths=paths));continue
        path=paths[0];raw=contents[path];m=read(ROOT/'maxperf-v30/revision2/profile386/full'/(name+'.json'));p=pefile.PE(data=raw);source_digest=core.sha(raw);changes=[]
        if arm=='B' and name!='user32.dll':
            try:data,changes=specialize(raw,m,cpu)
            except AssertionError as e:modules.append(dict(module=name,status='LOCAL_CONTRACT_BLOCKED',reason=str(e)));continue
            old.prep.put_guest(vm/'disk-cas-lab.img',path,data);raw=data;p=pefile.PE(data=raw)
        base=base_map.get(actual_name,p.OPTIONAL_HEADER.ImageBase);image=prof.rebased(p,base)
        removed=name=='user32.dll' and p.sections[-1].VirtualAddress==0x4f000 and p.OPTIONAL_HEADER.AddressOfEntryPoint==m['original_entry_rva']
        if removed:
            approved=read(ROOT/'superopt-v41/layout-hypotheses.json')['rows'];assert any(x.get('sha256')==core.sha(raw) and x.get('module')==name and x.get('variant')=='raw-and-virtual' for x in approved)
        for ins in ([] if removed else instructions(image[m['entry_rva']:m['entry_rva']+m['stub_size']])):
            at=m['entry_rva']+ins.address;points.append(dict(image=name,rva=at,pc=base+at,bytes=bytes(ins.bytes).hex(),asm=ins.mnemonic+' '+ins.op_str,role='selector',entry=m['entry_rva'],finish=m['original_entry_rva'],base=base))
        finish=m['hook']['rva']+len(bytes.fromhex(m['hook']['original'])) if m.get('hook') else m['original_entry_rva']
        if finish:points.append(dict(image=name,rva=finish,pc=base+finish,bytes=image[finish:finish+8].hex(),role='original-entry',base=base))
        modules.append(dict(module=name,path=path,before_sha256=source_digest,installed_sha256=core.sha(raw),base=base,entry=m['entry_rva'],finish=finish,original_entry_zero=m['original_entry_rva']==0,status='INSTALLED_PRIVATE_COHORT',selector_bypassed=arm=='B',storage_page_removed=removed,changes=changes,local_image_contract_only=True))
    # Only A has a selector; B is measured independently through child QPC.
    original=(OUT/'loader-lab/U40OLD.DLL').read_bytes();p=pefile.PE(data=original);base=0x62000000;m=read(ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json')
    for ins in instructions(p.get_data(m['entry_rva'],m['stub_size'])):
        at=m['entry_rva']+ins.address;points.append(dict(image='USER32-alias-A',rva=at,pc=base+at,bytes=bytes(ins.bytes).hex(),asm=ins.mnemonic+' '+ins.op_str,role='selector',entry=m['entry_rva'],finish=m['original_entry_rva'],base=base))
    at=m['original_entry_rva'];points.append(dict(image='USER32-alias-A',rva=at,pc=base+at,bytes=p.get_data(at,8).hex(),role='original-entry',base=base))
    modules.append(dict(module='USER32-alias-A',status='FIXTURE',entry=m['entry_rva'],finish=at,base=base,forced_relocation_trace_not_covered=True))
    assert len(points)<2048
    put(folder/'clock-all.txt',''.join(f"{q['pc']:x} {i:x} {q['bytes']}\n" for i,q in enumerate(points)).encode())
    put(folder/'clock-all.json',(json.dumps(dict(points=points,modules=modules),indent=2)+'\n').encode())
    put(folder/'cohort.json',(json.dumps(dict(CPU=cpu,arm=arm,rep=rep,modules=modules,disk_preboot_sha256=sha(vm/'disk-cas-lab.img'),active_image=False),indent=2)+'\n').encode())
    # NTFS host compression only affects this disposable copy; all arms use it.
    r=subprocess.run(['compact.exe','/C','/I','/Q',str(vm/'disk-cas-lab.img'),str(vm/'ntfs-secondary.img')],capture_output=True)
    put(folder/'host-compression.txt',r.stdout+r.stderr)
    return folder

def setup(vm,folder):
    exe=OUT/'observer/86Box.exe';binding=read(OUT/'clock-calibration-direct-model/symbol-binding.json');assert binding['exe_sha256']==sha(exe)
    assert binding['CPU_header_sha256']==sha(ROOT.parent/'86box-eisa-master-local/source/src/cpu/cpu_table.h')
    reader=Reader.__new__(Reader);reader.exe=exe.resolve();reader.sha=binding['exe_sha256'];reader.symbols=binding['symbol_RVAs']
    os.environ['PATH']=str(prof.APP)+';'+str(prof.DEPS/'bin')+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(prof.APP/'plugins/platforms')
    (folder/'reports').mkdir(exist_ok=True);rompath=vm/'roms' if (vm/'roms').exists() else ROOT/'superopt-v32/profile-runtime/emulator52/roms'
    ns=dict(prof.helper.__dict__,ROOT=folder,PRIVATE_EXE=exe,ROMPATH=rompath,read_effective_cpu=reader)
    code=inspect.getsource(prof.helper.main).replace("exe=ROOT/'emulator52/86Box.exe'","exe=PRIVATE_EXE").replace("args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log')]","args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]")
    assert code.count('result=summarize(data)')==2;code=code.replace('result=summarize(data)',"result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)")
    exec(compile(code,'<v41 private runner with mandatory actual CPU observation>','exec'),ns);return ns['main']

def run(folder):
    bind();folder=Path(folder);vm=folder/'vm';assert not (folder/'windows-result.json').exists()
    cpu=read(folder/'cohort.json')['CPU'];requested=next(c for c in PROFILES if c['name']==cpu)
    assert read(OUT/'opcode-debit-calibration.json')['passed']
    os.environ['NT4_SELECTOR40_CFG']=str(folder/'clock-all.txt');os.environ['NT4_PROFILE_V32_CFG']=str(folder/'retire.txt');os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json')
    scope=dict(old.__dict__,LAB=LAB);src=inspect.getsource(old.summary).replace("320*4","2048*4");exec(compile(src,'<v41 complete isolated child result>','exec'),scope)
    launch=setup(vm,folder);sys.argv=[sys.argv[0],'run','1800']
    launch(vm_dir=vm,summary_fn=scope['summary'],first_capture_seconds=60,post_logon_seconds=1800,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'] and r.get('expanded_workload',{}).get('pulse',0)>=40,cpu_label=folder.name)
    result=read(folder/'reports/run/result.json');actual=result.get('effective_cpu_model',{})
    qualified=actual.get('status')=='OBSERVED' and actual['family']==requested['family'] and actual['hz']==requested['speed'] and actual['multiplier']==requested['multi'] and math.isclose(actual['bus_hz'],requested['speed']/requested['multi'],rel_tol=1e-8)
    result.update(CPU_requested=cpu,CPU_qualified=qualified,instrumentation_sha256=sha(OUT/'observer/86Box.exe'))
    put(folder/'windows-result.json',(json.dumps(result,indent=2)+'\n').encode());assert qualified,'CPU clock UNKNOWN/INVALID: run not timing evidence'
    a=result.get('loader40',[]);print('V41 finished',folder.name,'loader',hex(a[0]) if a else 'UNKNOWN','samples',a[1] if a else None,flush=True)

if __name__=='__main__':
    if sys.argv[1]=='prepare':print(prepare(*sys.argv[2:5]))
    elif sys.argv[1]=='run':run(sys.argv[2])
    else:
        folder=prepare(*sys.argv[2:5]);run(folder)
