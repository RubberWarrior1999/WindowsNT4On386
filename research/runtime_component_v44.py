"""Fresh v44 component cohort, with v43 media only as read-only inputs."""
from v44_common import *
import runtime_atomic_v43 as old,inspect
from read_targets_v44 import setup_full
from selector_performance_v40 import PROFILES
LAB=OUT/os.environ.get('V44_COMPONENT_LAB','component-lab-r3')

def prepare(cpu,rep):
    for name in ['static-sites-r2.json','XCHG-exact-encoding-candidates.json']:
        put(OUT/name,(ROOT/'superopt-v43'/name).read_bytes())
    source=inspect.getsource(old.prepare).replace("tag='-v43-'","tag='-v44-'").replace("folder/'v43-prepared.json'","folder/'v44-prepared.json'")
    scope=dict(old.__dict__,OUT=OUT,LAB=LAB,put=put,read=read,sha=sha)
    exec(compile(source,'<v44 independent component clone preparation>','exec'),scope);folder=scope['prepare'](cpu,rep)
    old.previous.old.prep.VM=folder/'vm'
    old.previous.old.prep.put_guest(folder/'vm/disk-cas-lab.img','/WINNT/SYSTEM32/C44CSR.DLL',(LAB/'C44CSR.DLL').read_bytes())
    configure_calls(folder)
    emit('prepared-'+folder.name+'.json',dict(folder=str(folder),CPU=cpu,rep=rep,disk_sha256=sha(folder/'vm/disk-cas-lab.img'),fixture_sha256=sha(LAB/'C44CSR.DLL'),actual_CSRSS_module_patched=False))
    return folder

def configure_calls(folder):
    catalog=read(OUT/'consumer-catalog.json');extra=[];rebased_cache={}
    import profile_superopt_v34 as prof
    for item in catalog['rows']:
        name=item['module'];base=item['image_base']
        if name not in rebased_cache:rebased_cache[name]=pe((OUT/'consumer-images'/name).read_bytes()).get_memory_mapped_image()
        blob=rebased_cache[name];at=item['rva'];extra.append(dict(module=name,rva=at,pc=base+at,expected=blob[at:at+6].hex(),kind='consumer-call',callee=item['callee'],image_sha256=item['image_sha256'],preferred_base=base))
    # Keep the historic 234 probes and add source-byte-attested caller sites.
    original=read(folder/'atomic-targets.json');rows=original+extra;assert len(rows)<4096
    put(folder/'profile-targets44.txt',''.join(f"{r['pc']:x} 0 {n:x} {r['expected']}\n" for n,r in enumerate(rows)).encode());put(folder/'profile-targets44.json',(json.dumps(rows,indent=2)+'\n').encode())

def run(cpu,rep):
    assert read(OUT/'calibration-results-r2.json')['passed'] and read(OUT/'reader-qualification-r2.json')['passed'] and read(OUT/'target-reader-qualification-r2.json')['passed']
    if '--resume-prepared' in sys.argv:
        from inspect_installed_boot import FAT16
        folder=OUT/'windows'/f'{cpu}-performance-v44-B{rep}';assert not (folder/'reports/run').exists();assert read(folder/'cohort.json')['CPU']==cpu
        fs=FAT16(folder/'vm/disk-cas-lab.img')
        try:
            for name in ['C44CSR.DLL','U43LAB.EXE','NT4PERF.DLL']:assert hashlib.sha256(fs.content('/WINNT/SYSTEM32/'+name)).hexdigest()==sha(LAB/name)
        finally:fs.close()
        configure_calls(folder);emit('prepared-'+folder.name+'.json',dict(folder=str(folder),CPU=cpu,rep=rep,disk_sha256=sha(folder/'vm/disk-cas-lab.img'),fixture_sha256=sha(LAB/'C44CSR.DLL'),actual_CSRSS_module_patched=False))
    else:folder=prepare(cpu,rep)
    vm=folder/'vm';os.environ['NT4_PROFILE_V32_CFG']=str(folder/'profile-targets44.txt');os.environ['NT4_UD43_OUTPUT']=str(folder/'ud44');os.environ['NT4_UD43_PHASE']='69000000';os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json')
    old.previous.old.LAB=LAB
    launch=setup_full(vm,folder);sys.argv=[sys.argv[0],'run','900']
    launch(vm_dir=vm,summary_fn=old.summary,first_capture_seconds=30,post_logon_seconds=900,stop_when=lambda r:r.get('expanded_workload',{}).get('marker')in ['0x34e0bad0','0x34e0d00d'] and (r.get('expanded_workload',{}).get('marker')=='0x34e0bad0' or r.get('expanded_workload',{}).get('pulse',0)>=16),cpu_label=folder.name)
    value=read(folder/'reports/run/result.json');actual=value['effective_cpu_model'];requested=next(p for p in PROFILES if p['name']==cpu)
    qualified=actual.get('status')=='OBSERVED' and actual['hz']==requested['speed'] and actual['family']==requested['family'] and actual['multiplier']==requested['multi']
    assert qualified;value.update(CPU_requested=cpu,CPU_qualified=qualified,observer_sha256=sha(OUT/'observer-r2/86Box.exe'),component_semantics_issue_count=value.get('V43',[0]*12)[11],actual_CSRSS_module_patched=False)
    put(folder/'windows-result.json',(json.dumps(value,indent=2)+'\n').encode());print('Component v44',cpu,hex(value.get('V43',[0,0,0])[2]),'issues',value['component_semantics_issue_count'],flush=True)

if __name__=='__main__':run(sys.argv[1],sys.argv[2])
