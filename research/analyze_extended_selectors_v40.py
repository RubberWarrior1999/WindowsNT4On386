from selector_performance_v40 import *
from analyze_selector_v40 import phase
from qualify_profiles_complete_v40 import config
import collections,statistics,hashlib

def file_sha(file):
    with file.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def last_trace(file):
    # Each bounded event array is <32 MiB. Read only the tail, and never
    # interpret an incomplete publication as an empty/successful trace.
    size=file.stat().st_size;offset=max(0,size-32*1024*1024)
    with file.open('rb') as stream:stream.seek(offset);tail=stream.read()
    lines=tail.splitlines()
    if offset:lines=lines[1:]
    for line in reversed(lines):
        try:r=json.loads(line)
        except ValueError:continue
        if r.get('epoch')==r.get('end_epoch'):return r
    return None

def analyze(folder):
    meta=json.loads((folder/'clock-all.json').read_text());points=meta['points'];resultfile=folder/'windows-result.json'
    if not resultfile.exists():return dict(case=folder.name,status='not-completed')
    result=json.loads(resultfile.read_text());frames=collections.defaultdict(list);calls=[];hits=collections.Counter();exceptions=[];traces=[];ambiguous=0
    inv={r['module']:r for r in json.loads((OUT/'eleven-selector-inventory.json').read_text())['rows']}
    for file in folder.glob('clock-all.txt.clock.*.jsonl'):
        t=last_trace(file)
        if t is None:continue
        traces.append(dict(path=str(file),sha256=file_sha(file),epoch=t['epoch'],overflow=t['overflow'],unreadable=t['unreadable'],mismatched_variant_bytes=t['mismatch']))
        for e in t['events']:
            p=points[e['id']];name=p['image'];at=p['rva'];hits[e['id']]+=1
            if p['role']=='exception-record':
                x=e.get('exception_record');ctx=e.get('context_gpr_pc');exceptions.append(dict(tick=e['tick'],CR3=e['cr3'],record=x,context=ctx,exception_code=hex(x[0]) if x else None,exception_PC=hex(x[3]) if x else None,fault_information=x[5:5+min(x[4],15)] if x else None,observation_complete=bool(x and ctx)));continue
            if name not in inv:continue
            entry=inv[name]['selector_entry'];finish=next((m.get('finish') for m in meta['modules'] if m['module']==name),None);key=(name,e['cr3'])
            if at==entry and p['role']=='selector':frames[key].append(dict(start=e,last=e,phases=collections.Counter(),active=None));continue
            if p['role'] not in ['selector','original-entry']:continue
            candidates=[f for f in frames[key] if (e['esp']==f['start']['esp'] if at==finish else 0<=f['start']['esp']-e['esp']<=128)]
            if len(candidates)!=1:
                if len(candidates)>1:ambiguous+=1
                continue
            f=candidates[0];previous=f['last'];pa=points[previous['id']]['rva'];elapsed=e['tick']-previous['tick'];assert elapsed>=0
            if name=='user32.dll':
                if pa==0x4f1e2:f['active']='prepare page protection'
                if pa==0x4f221:f['active']='restore page protection'
                f['phases'][phase(pa,f['active'])]+=elapsed
            f['last']=e
            if at==finish:
                frames[key].remove(f);calls.append(dict(module=name,CR3=e['cr3'],start_tick=f['start']['tick'],end_tick=e['tick'],elapsed_model_cycles=e['tick']-f['start']['tick'],entry_stack=f['start']['stack'],reason=f['start']['stack'][2] if name in ['user32.dll','gdi32.dll','msvcrt.dll'] and f['start']['stack'] else None,phases=dict(f['phases']),exclusive_CPU_time=False,includes_scheduling_interrupts_and_kernel_calls=True))
    loaded={m['module']:m['base'] for m in result.get('loaded_kernel_modules',[])}
    loaded.update({m['module']:m['base'] for m in result.get('loaded_user_modules',[])})
    modules=[]
    for m in meta['modules']:
        name=m['module'];observations=sum(hits[i] for i,p in enumerate(points) if p['image']==name);base=loaded.get(name.removeprefix('up-'));attributed=[c for c in calls if c['module']==name]
        if m['status']!='configured-not-yet-observed':status=m['status']
        elif observations:status='instruction-checkpoints-observed'
        elif base is None:status='load-state-unknown-or-not-observed'
        elif base!=m['base']:status='loaded-at-different-base-no-cost-claim'
        else:status='loaded-no-matching-initializer-checkpoint-observed'
        modules.append(dict(**m,observed_status=status,actual_listed_base=base,checkpoint_dispatch_entries=observations,completed_initializer_paths=len(attributed),elapsed_cycle_min=min((c['elapsed_model_cycles'] for c in attributed),default=None),elapsed_cycle_max=max((c['elapsed_model_cycles'] for c in attributed),default=None)))
    operations=[dict(**p,dispatch_entries=hits[i],complete_window_retirement_not_attested=True) for i,p in enumerate(points) if p['role'].startswith(('operation-','whole-window-'))]
    expected=next(p for p in PROFILES if p['name']==result['CPU_requested']);cfg=config(folder/'vm/86box.cfg')['Machine'];actual=dict(family=cfg['cpu_family'],hz=int(cfg['cpu_speed']),multiplier=float(cfg['cpu_multi']),machine=cfg['machine']);actual['bus_hz']=actual['hz']/actual['multiplier']
    clock_match=actual['family']==expected['family'] and actual['hz']==expected['speed'] and actual['multiplier']==float(expected['multi'])
    a=result.get('loader40',[]);work=result.get('expanded_workload',{})
    status='functional-workload-passed' if work.get('marker')=='0x34e0d00d' else 'functional-workload-incomplete'
    bugcheck=result.get('bugcheck',[])
    if bugcheck and int(str(bugcheck[0]),0)!=0:status='observed-Windows-failure'
    calibrated=[]
    for calibration in [OUT/'clock-calibration-r4/result.json',OUT/'clock-calibration-exceptions/result.json']:
        if calibration.exists():
            cal=json.loads(calibration.read_text())
            if cal['passed'] and cal['exe_sha256']==result.get('instrumentation_sha256') and any(r['CPU']['name']==result['CPU_requested'] for r in cal['rows']):calibrated.append(dict(path=str(calibration),sha256=core.sha(calibration.read_bytes())))
    out=dict(case=folder.name,CPU_requested=expected,CPU_effective_saved_configuration=actual,CPU_configuration_matches=clock_match,clock_cost_qualified=result.get('clock_cost_qualified',False) and clock_match,actual_PCR_family=result.get('guest_processor_family'),status='functional-workload-passed' if work.get('marker')=='0x34e0d00d' else 'functional-workload-incomplete',workload=work,lifecycle_status='passed' if a and a[0]==0x40aad00d else 'not-passed',lifecycle_errors=[a[64+n*32+5] for n in range(min(a[6],8))] if a else [],modules=modules,initializer_calls=calls,operation_entry_observations=operations,exception_observations=exceptions,traces=traces,open_frames=sum(len(v) for v in frames.values()),ambiguous_frame_matches=ambiguous,all_readers_closed=False,certified_bytes=0,production_eligible=False)
    out.update(status=status,guest_bugcheck=bugcheck,clock_cost_qualified=bool(calibrated) and clock_match,clock_qualification_artifacts=calibrated,lifecycle_child_exit=a[40] if len(a)>43 else None,lifecycle_child_wait=a[41] if len(a)>43 else None,parent_post_lifecycle_USER32_test=a[43] if len(a)>43 else None)
    atomic_json(folder/'extended-analysis.json',out);return out

def main():
    rows=[analyze(f) for f in sorted((OUT/'windows').iterdir()) if (f/'clock-all.json').exists()]
    atomic_json(OUT/'extended-windows-analysis.json',dict(rows=rows,certified_bytes=0,selector_retirement_authorized=False));print([(r['case'],r['status'],len(r.get('initializer_calls',[])),len(r.get('exception_observations',[]))) for r in rows],flush=True)

if __name__=='__main__':main()
