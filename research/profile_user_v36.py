"""Fresh invisible VM: modal USER32 workload and exact NTVDM arithmetic sites."""
from superopt_v36 import *
import build_workload_v34 as builder,prepare_workload_v34 as prep,profile_superopt_v34 as profiler,run_workload_v34 as runner
from inspect_installed_boot import FAT16
import inspect,shutil,os,struct
TAG=os.environ.get('NT4_PROFILE36_RUN_TAG','');assert TAG in ['', '-r2','-r3']
LAB=OUT/('workload-lab'+TAG);RUNTIME=OUT/('profile-runtime'+TAG);VM=RUNTIME/'vm';OBS=[]
CONFIG=OUT/('runtime-targets'+TAG+'.txt');REPORT='v36-USER32-NTVDM-run'+(TAG[2:] if TAG else '1')

def build():
    LAB.mkdir(exist_ok=True);source=(ROOT/'workload_ntfs_v34.c').read_text().replace('volatile DWORD Nt4PerfState[64];','volatile DWORD Nt4PerfState[64] __attribute__((aligned(256)));')
    source=source.replace('static DWORD WINAPI worker(void*unused)',(ROOT/'workload_user_v36.h').read_text()+'\nstatic DWORD WINAPI worker(void*unused)')
    source=source.replace('    Nt4PerfState[0]=0x34e0d00d;','    if(!user36())return fail(60);\n    if(!text36())return fail(61);\n    Nt4PerfState[0]=0x34e0d00d;')
    file=LAB/'workload_user_v36.c';file.write_text(source);scope=dict(builder.__dict__,LAB=LAB)
    code=inspect.getsource(builder.main).replace("ROOT/'workload_ntfs_v34.c'","LAB/'workload_user_v36.c'")
    exec(compile(code,'<v36 own diagnostic build>','exec'),scope);scope['main']()

def prepare():
    assert not (OUT/('profile-prepared'+TAG+'.json')).exists();VM.mkdir(parents=True,exist_ok=True);source=ROOT/'superopt-v35/workload-runtime/vm';inputs=[]
    for name in ['disk-cas-lab.img','boot-cd-classic.img','ntfs-secondary.img','86box.cfg']:
        p=source/name;digest=core.sha(p.read_bytes());inputs.append(dict(path=str(p),sha256=digest))
        if (VM/name).exists():assert core.sha((VM/name).read_bytes())==digest,'Refusing to reuse a modified preparation'
        else:shutil.copy2(p,VM/name)
    if not (VM/'nvr').exists():shutil.copytree(source/'nvr',VM/'nvr')
    if (source/'roms').exists() and not (VM/'roms').exists():shutil.copytree(source/'roms',VM/'roms')
    prep.VM=VM
    prep.put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes())
    prior=json.loads((ROOT/'superopt-v35/workload-runtime/reports/v35-NTFS-display-386-run5/result.json').read_text());maps={r['module']:r['base'] for r in prior['loaded_user_modules']};fs=FAT16(VM/'disk-cas-lab.img');payloads={m:fs.content('/WINNT/SYSTEM32/'+m) for m in ['USER32.DLL','NTVDM.EXE']};fs.close();rows=[]
    (OUT/'loaded-payloads').mkdir(exist_ok=True)
    for module,data in payloads.items():(OUT/'loaded-payloads'/module.lower()).write_bytes(data)
    def add(module,at,kind,old=None,entry_hits=None):
        raw=payloads[module.upper()];p=pefile.PE(data=raw);base=maps.get(module,p.OPTIONAL_HEADER.ImageBase);mapped=profiler.rebased(p,base);size=len(bytes.fromhex(old)) if old else 16
        if any(r['pc']==base+at for r in rows):return
        rows.append(dict(module=module,rva=at,pc=base+at,base=base,cr3=0,kind=kind,expected=mapped[at:at+size].hex(),expected_size=size,source_sha256=core.sha(raw),preferred_window_matches=old is None or p.get_data(at,size).hex()==old,kernel_global=False,prior_function_entry_hits=entry_hits))
    add('user32.dll',0x222fc,'arithmetic-window',OLD.hex())
    p=pefile.PE(data=payloads['USER32.DLL'])
    for e in p.DIRECTORY_ENTRY_EXPORT.symbols:
        if e.name in [b'MessageBoxA',b'MessageBoxW',b'SoftModalMessageBox']:add('user32.dll',e.address,'function-entry')
    priorfreq=json.loads((ROOT/'superopt-v35/frequency-profile-r5.json').read_text())
    for r in priorfreq['targets']:
        if r['module']=='ntvdm.exe':add('ntvdm.exe',r['rva'],'function-entry',entry_hits=r['hits'])
    for r in json.loads((OUT/'ntvdm-discovery.json').read_text())['windows']:add('ntvdm.exe',r['rva'],'arithmetic-window',r['old'],r['function_entry_hits'])
    cfg=profiler.config(CONFIG,rows)
    atomic_json(OUT/('profile-prepared'+TAG+'.json'),dict(inputs=inputs,experimental_clone=str(VM),config=str(cfg),targets=len(rows),source_experiment_unchanged=True,ISO_untouched=True))

def summary(data):
    from verify_runtime_v17 import PresentCapture
    r=runner.summary(data);s=r.get('expanded_workload',{});c=PresentCapture.__new__(PresentCapture);c.data=data
    if not r.get('kernel_present'):return r
    c.base=int(r['kernel_base'],16)
    if s.get('base'):
        meta=json.loads((LAB/'workload.json').read_text());at=meta['exports']['Nt4User36']
        try:r['USER36']=list(struct.unpack('<16I',c.read(s['base']+at,64,s['CR3'])))
        except ValueError:pass
    for process in r.get('processes',[]):
        if process['name'].lower()!='ntvdm.exe':continue
        try:
            ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);base=c.val(c.val(ep+0x18c)+8,cr3);head=c.read(base,64,cr3);assert head[:2]==b'MZ';nt=int.from_bytes(head[60:64],'little');h=c.read(base+nt,84,cr3);p=pefile.PE(str(OUT/'loaded-payloads/ntvdm.exe'))
            assert h[:4]==b'PE\0\0' and int.from_bytes(h[8:12],'little')==p.FILE_HEADER.TimeDateStamp and int.from_bytes(h[80:84],'little')==p.OPTIONAL_HEADER.SizeOfImage
            record=dict(base=base,CR3=cr3,eprocess=process['eprocess'],MZ_timestamp_SizeOfImage_verified=True)
            if record not in OBS:OBS.append(record)
        except (ValueError,AssertionError):pass
    r['NTVDM_mapping_observations']=OBS.copy();return r

def run():
    ready=OUT/('profile-prepared'+TAG+'.json');assert ready.exists() and CONFIG.exists(),'Complete preparation before launching the emulator'
    prepared=json.loads(ready.read_text());assert prepared['config']==str(CONFIG)
    os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');os.environ['NT4_PROFILE_V32_CFG']=str(CONFIG);profiler.RUNTIME=RUNTIME
    exe=ROOT/'superopt-v34/profiler/86Box.exe';atomic_json(OUT/('runtime-engine'+TAG+'.json'),dict(path=str(exe),sha256=core.sha(exe.read_bytes()),config_sha256=core.sha((VM/'86box.cfg').read_bytes()),CPU='am386-dx40',invisible_private_desktop=True))
    launch=profiler.setup(VM,exe);sys.argv=[sys.argv[0],REPORT,'1200']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=1200,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-v36-USER32-NTVDM')
    file=RUNTIME/'reports'/REPORT/'result.json';d=json.loads(file.read_text());d.update(original_launcher_engine_label=d.get('engine'),engine='Private source-built 86Box profiler',exe_sha256=core.sha(exe.read_bytes()));atomic_json(file,d)

def analyze():
    file=RUNTIME/'reports'/REPORT/'result.json';r=json.loads(file.read_text());assert r['invisible'] and r['private_desktop_never_activated'];cfg=CONFIG;rows=json.loads(cfg.with_suffix('.json').read_text());sources=profiler.counts(cfg);totals=collections.Counter()
    for source in sources:
        for ident,pc,cr3,attempts,hits,mismatch,unreadable,contexts,overflow in source['last_complete']['targets']:
            assert pc==rows[ident]['pc'] and attempts==hits+mismatch+unreadable and hits==sum(n for _,n in contexts)+overflow;totals[ident]+=hits
    enginefile=OUT/('runtime-engine'+TAG+'.json');ready=OUT/('profile-prepared'+TAG+'.json')
    ordered=enginefile.exists() and ready.stat().st_mtime<=enginefile.stat().st_mtime
    maps={m['module']:m['base'] for m in r.get('loaded_user_modules',[])};out=[]
    for n,t in enumerate(rows):
        bound=maps.get(t['module'])==t['base'] if t['module']!='ntvdm.exe' else any(m['base']==t['base'] for m in r.get('NTVDM_mapping_observations',[]))
        out.append(dict(t,hits=totals[n],frequency_eligible=bound and t['preferred_window_matches'] and ordered,status='instrumentation-setup-order-not-certified' if not ordered else 'verified-frequency' if bound and totals[n] else 'loaded-site-unobserved' if bound else 'mapping-unobserved'))
    atomic_json(OUT/('frequency-profile'+TAG+'.json'),dict(targets=out,source_report=str(file),sources=sources,USER36=r.get('USER36'),workload_completed=r.get('expanded_workload',{}).get('marker')=='0x34e0d00d',setup_precedes_launch=ordered,bugcheck=r['bugcheck'],CPU='am386-dx40',candidate_counts_not_inferred_from_function_entries=True,counts_scope='boot plus directed workload; no per-call causality claim'))
    print('USER32 window count',out[0]['hits'],'bound',out[0]['frequency_eligible'],'workload',r.get('USER36'),flush=True)

if __name__=='__main__':{'build':build,'prepare':prepare,'run':run,'analyze':analyze}[sys.argv[1]]()
