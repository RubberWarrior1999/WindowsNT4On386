from v43_common import *
import runtime_selectors_v41 as previous,inspect,shutil,subprocess,math
from read_targets_v43 import setup_full as setup
from inspect_installed_boot import FAT16
from verify_runtime_v17 import PresentCapture
from selector_performance_v40 import PROFILES
LAB=OUT/'workload-lab-r5'

def prepare(cpu,rep):
    previous.OUT=OUT;previous.LAB=LAB
    for c in PROFILES:put(OUT/'profiles'/c['name']/'user32.dll',(ROOT/'superopt-v41/profiles'/c['name']/'user32.dll').read_bytes())
    put(previous.LAB/'U40LOAD.EXE',(previous.LAB/'U43LAB.EXE').read_bytes())
    src=inspect.getsource(previous.prepare).replace("tag='-v41-'","tag='-v43-'")
    scope=dict(previous.__dict__,OUT=OUT,LAB=previous.LAB);exec(compile(src,'<v43 independent clone preparation>','exec'),scope)
    folder=scope['prepare'](cpu,'B',rep);vm=folder/'vm';previous.old.prep.VM=vm
    previous.old.prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/U43LAB.EXE',(previous.LAB/'U43LAB.EXE').read_bytes())
    fs=FAT16(vm/'disk-cas-lab.img');rows=[];images={};prior=read(OUT/'static-sites-r2.json')['rows']
    try:
        for item in prior:
            path=item['guest_path'];name=item['module']
            if path not in images:
                raw=fs.content(path);p=fast_pe(raw);base=p.OPTIONAL_HEADER.ImageBase
                blob=previous.prof.rebased(p,base);images[path]=(p,blob,hashlib.sha256(raw).hexdigest())
            p,blob,digest=images[path];at=item['rva'];size=len(bytes.fromhex(item['bytes']));base=p.OPTIONAL_HEADER.ImageBase
            rows.append(dict(module=name,rva=at,base=base,pc=base+at,expected=blob[at:at+size].hex(),kind='v42-site',source_sha256=digest,static_evidence=item['evidence']))
        for name in ['KERNEL32.DLL','NTDLL.DLL']:
            p,blob,digest=images['/WINNT/SYSTEM32/'+name]
            for e in p.DIRECTORY_ENTRY_EXPORT.symbols:
                if e.name and (b'Interlocked' in e.name or e.name in [b'KiUserApcDispatcher',b'KiUserCallbackDispatcher',b'KiUserExceptionDispatcher',b'NtContinue',b'NtCallbackReturn']):
                    rows.append(dict(module=name.lower(),rva=e.address,base=p.OPTIONAL_HEADER.ImageBase,pc=p.OPTIONAL_HEADER.ImageBase+e.address,expected=blob[e.address:e.address+5].hex(),kind='export-entry',export=e.name.decode(),source_sha256=digest))
        for c in read(ROOT/'atomic-ras-v42/native-copy-correlations.json')['rows']:
            p,blob,digest=images['/WINNT/SYSTEM32/'+c['module'].upper()]
            for at,label in [(c['compat_rva'],'existing-386-atomic'),(c['source_rva'],'existing-canonical-detour')]:
                rows.append(dict(module=c['module'],rva=at,base=p.OPTIONAL_HEADER.ImageBase,pc=p.OPTIONAL_HEADER.ImageBase+at,expected=blob[at:at+3].hex(),kind=label,source_sha256=digest))
    finally:fs.close()
    assert len(rows)<4096
    cohort=read(folder/'cohort.json');bases={r['module']:r.get('base') for r in cohort['modules'] if r.get('base')}
    fs=FAT16(vm/'disk-cas-lab.img')
    try:
        for item in read(OUT/'XCHG-exact-encoding-candidates.json')['rows']:
            name=item['module'];source=next(r for r in cohort['modules'] if r['module']==name or r['module']=='up-'+name);path=source['path'];raw=fs.content(path);p=fast_pe(raw);at=item['rva'];base=source['base'];blob=previous.prof.rebased(p,base)
            original=blob[at:at+3]
            for displacement,expected,state in [(0,original,'LOCK-prefix'),(0,b'\x90'+original[1:],'NOP-prefix-state'),(1,original[1:],'unprefixed-XCHG-interior')]:
                rows.append(dict(module=name,rva=at+displacement,canonical_rva=at,base=base,pc=base+at+displacement,expected=expected.hex(),kind='redundant-XCHG-lock-prefix',effective_state=state,source_sha256=hashlib.sha256(raw).hexdigest(),static_evidence='candidate helper; full reference closure pending'))
    finally:fs.close()
    assert len(rows)<4096
    cfg=folder/'atomic-targets.txt';put(cfg,''.join(f"{r['pc']:x} 0 {i:x} {r['expected']}\n" for i,r in enumerate(rows)).encode());put(folder/'atomic-targets.json',(json.dumps(rows,indent=2)+'\n').encode())
    cfgtext=(vm/'86box.cfg').read_text(encoding='utf-8');put(folder/'requested-before-run.cfg',cfgtext.encode())
    put(folder/'v43-prepared.json',(json.dumps(dict(CPU=cpu,disk_sha256=sha(vm/'disk-cas-lab.img'),workload_sha256=sha(previous.LAB/'NT4PERF.DLL'),diagnostic_sha256=sha(previous.LAB/'U43LAB.EXE'),targets=len(rows),private=True),indent=2)+'\n').encode())
    return folder

def summary(data):
    # v41's fallback handles transient kernel lists. Its user inventory only
    # covers Winlogon, so collect each observed process separately below.
    previous.old.LAB=LAB
    try:r=previous.old.runner.summary(data)
    except (ValueError,AssertionError,struct.error) as error:
        r=previous.old.runner.guest.summary(data);r['module_inventory_unknown']=str(error)
    if not r.get('kernel_present'):return r
    cap=PresentCapture.__new__(PresentCapture);cap.data=data;cap.base=int(r['kernel_base'],16)
    allmods=[];unknown=[]
    for process in r.get('processes',[]):
        try:
            ep=int(process['eprocess'],16);cr3=cap.val(ep+0x18);peb=cap.val(ep+0x18c)
            if not peb:unknown.append(dict(process=process['name'],reason='PEB absent/kernel process'));continue
            ldr=cap.val(peb+0xc,cr3)
            if not ldr:unknown.append(dict(process=process['name'],reason='LDR uninitialized'));continue
            head=ldr+0xc;node=cap.val(head,cr3);seen=set()
            while node!=head:
                if not node or node in seen or len(seen)>=256:raise ValueError('module list transient or cyclic')
                seen.add(node);n=int.from_bytes(cap.read(node+0x2c,2,cr3),'little');fn=int.from_bytes(cap.read(node+0x24,2,cr3),'little')
                if n>1024 or fn>2048:raise ValueError('module name invalid/transient')
                name=cap.read(cap.val(node+0x30,cr3),n,cr3).decode('utf-16-le').lower();full=cap.read(cap.val(node+0x28,cr3),fn,cr3).decode('utf-16-le')
                base=cap.val(node+0x18,cr3);size=cap.val(node+0x20,cr3)
                allmods.append(dict(process=process['name'],eprocess=ep,CR3=cr3,module=name,path=full,base=base,SizeOfImage=size))
                node=cap.val(node,cr3)
            if process['name'].lower()=='winlogon.exe':
                try:r['V43']=list(struct.unpack('<4096I',cap.read(0x69000000,16384,cr3)))
                except (ValueError,struct.error):r['V43_unknown']=True
        except (ValueError,struct.error,UnicodeError) as e:unknown.append(dict(process=process['name'],reason=str(e)))
    r['all_process_modules']=allmods;r['module_states_unknown']=unknown
    return r

def run(cpu,rep):
    assert read(OUT/'calibration-results-r4.json')['passed']
    assert read(OUT/'reader-qualification-r4.json')['passed']
    assert read(OUT/'target-reader-qualification-r4.json')['passed']
    if '--resume-prepared' in sys.argv:
        folder=OUT/'windows'/f'{cpu}-performance-v43-B{rep}'
        assert not (folder/'reports/run').exists() and not (folder/'windows-result.json').exists()
        prepared=read(folder/'v43-prepared.json');assert prepared['CPU']==cpu and prepared['disk_sha256']==sha(folder/'vm/disk-cas-lab.img')
        assert prepared['workload_sha256']==sha(LAB/'NT4PERF.DLL') and prepared['diagnostic_sha256']==sha(LAB/'U43LAB.EXE')
    else:folder=prepare(cpu,rep)
    vm=folder/'vm';os.environ['NT4_PROFILE_V32_CFG']=str(folder/'atomic-targets.txt');os.environ['NT4_UD43_OUTPUT']=str(folder/'ud43');os.environ['NT4_UD43_PHASE']='69000000';os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json')
    previous.old.LAB=LAB;launch=setup(vm,folder);sys.argv=[sys.argv[0],'run','900']
    launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=30,post_logon_seconds=900,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0bad0','0x34e0d00d'] and (r.get('expanded_workload',{}).get('marker')=='0x34e0bad0' or r.get('expanded_workload',{}).get('pulse',0)>=16),cpu_label=folder.name)
    r=read(folder/'reports/run/result.json');requested=next(c for c in PROFILES if c['name']==cpu);actual=r['effective_cpu_model']
    qualified=actual.get('status')=='OBSERVED' and actual['family']==requested['family'] and actual['hz']==requested['speed'] and actual['multiplier']==requested['multi'] and math.isclose(actual['bus_hz'],requested['speed']/requested['multi'],rel_tol=1e-8)
    r.update(CPU_requested=cpu,CPU_qualified=qualified,observer_sha256=sha(OUT/'observer-r4/86Box.exe'))
    put(folder/'windows-result.json',(json.dumps(r,indent=2)+'\n').encode());assert qualified
    print('V43 Windows result',cpu,hex(r.get('V43',[0,0,0])[2]),r.get('expanded_workload',{}),flush=True)

if __name__=='__main__':run(sys.argv[1],sys.argv[2])
