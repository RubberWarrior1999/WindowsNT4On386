from selector_performance_v40 import *
import collections,statistics
def phase(at,active):
    if 0x4f154<=at<0x4f174:return 'AC detection'
    if 0x4f174<=at<0x4f190:return 'ID detection'
    if 0x4f190<=at<0x4f1ba:return 'CPUID detection'
    if 0x4f120<=at<0x4f154:return 'context save and state lock'
    if 0x4f1cf<=at<0x4f1e7:return 'prepare page protection'
    if 0x4f210<=at<0x4f226:return 'restore page protection'
    if 0x4f27e<=at<0x4f28c:return active or 'unknown protect call context'
    if at==0x4f202:return 'REP MOVSB including retry/fault elapsed'
    if 0x4f257<=at<0x4f262 or 0x4f28c<=at<0x4f29a:return 'instruction cache flush'
    if 0x4f1ba<=at<0x4f257:return 'header record traversal and checks'
    if 0x4f262<=at<0x4f27e:return 'publish state and restore context'
    return 'failure or unresolved phase'

def analyze_case(folder):
    result_path=folder/'windows-result.json'
    if not result_path.exists():return dict(case=folder.name,status='not-completed')
    r=json.loads(result_path.read_text());prep=json.loads((folder/'prepared.json').read_text());points=json.loads((folder/'clock-points.json').read_text())['points'];traces=[]
    for f in folder.glob('clock-points.txt.clock.*.jsonl'):
        complete=[]
        for line in f.read_text().splitlines():
            try:v=json.loads(line)
            except ValueError:continue
            if v.get('epoch')==v.get('end_epoch'):complete.append(v)
        if complete:traces.append(dict(file=str(f),sha256=core.sha(f.read_bytes()),last=complete[-1]))
    frames={};completed=[];unmatched=0;entry_observations=[]
    for trace in traces:
        t=trace['last'];events=t['events']
        for e in events:
            point=points[e['id']];key=(point['image'],e['cr3']);at=point['rva']
            if at==0xa306:entry_observations.append(dict(image=point['image'],cr3=e['cr3'],pc=e['pc'],tick=e['tick'],stack=e['stack'],reason=e['stack'][2] if e['stack'] else None))
            if at==0x4f120:
                frames.setdefault(key,[]).append(dict(start=e,last=e,entry_esp=e['esp'],reason=e['stack'][2] if e['stack'] else None,phases=collections.Counter(),active=None,instructions=0));continue
            candidates=[f for f in frames.get(key,[]) if (e['esp']==f['entry_esp'] if at==0xa306 else 0<=f['entry_esp']-e['esp']<=128)]
            if not candidates:continue
            if len(candidates)!=1:unmatched+=1;continue
            frame=candidates[0]
            previous=frame['last'];delta=e['tick']-previous['tick'];assert delta>=0
            pa=points[previous['id']]['rva']
            if pa==0x4f1e2:frame['active']='prepare page protection'
            if pa==0x4f221:frame['active']='restore page protection'
            frame['phases'][phase(pa,frame['active'])]+=delta;frame['instructions']+=1;frame['last']=e
            if at==0xa306:
                frames[key].remove(frame);completed.append(dict(image=point['image'],cr3=e['cr3'],reason=frame['reason'],total_elapsed_model_cycles=e['tick']-frame['start']['tick'],phases=dict(frame['phases']),observed_checkpoints=frame['instructions'],entry_stack=frame['start']['stack'],includes_kernel_calls_interrupts_and_scheduling=True,exclusive_CPU_time=False))
    rows=[];a=r.get('loader40');head=None
    if a:
        head=a[:64];frequency=a[3]+(a[4]<<32)
        for n in range(min(a[6],8)):
            q=a[64+32*n:96+32*n];ticks=q[7]+(q[8]<<32);free=q[9]+(q[10]<<32)
            rows.append(dict(index=n,passed=q[0]==0x40aad00d,variant='selector' if q[1]==0 else 'performance',forced_relocation=bool(q[2]),repetition=q[3],loaded_base=q[6],load_error=q[5],functional=bool(q[13]),unloaded=bool(q[14]),page_protection=q[15],load_QPC_ticks=ticks,unload_QPC_ticks=free,QPC_frequency=frequency,load_microseconds=ticks*1e6/frequency if frequency else None,unload_microseconds=free*1e6/frequency if frequency else None))
    lifecycle=bool(a and a[0]==0x40aad00d);work=r.get('expanded_workload',{});status='functional-and-lifecycle-passed' if lifecycle and work.get('marker')=='0x34e0d00d' else 'guest-workload-or-lifecycle-incomplete'
    if r.get('bugcheck',['0x0'])[0]!='0x0':status='guest-bugcheck'
    if 'error' in r or r.get('started') is False:status='instrumentation-failure'
    out=dict(case=folder.name,status=status,CPU_requested=prep['CPU'],Windows_machine=prep.get('Windows_machine'),system_sha256=prep['system_sha256'],source_report=str(result_path),source_report_sha256=core.sha(result_path.read_bytes()),workload=work,USER36=r.get('USER36'),lifecycle_header=head,lifecycle_rows=rows,selector_calls=completed,restored_entry_observations=entry_observations,open_selector_frames=sum(len(v) for v in frames.values()),unmatched_returns=unmatched,clock_sources=traces,clock_overflow=sum(t['last']['overflow'] for t in traces),clock_mismatch=sum(t['last']['mismatch'] for t in traces),clock_unreadable=sum(t['last']['unreadable'] for t in traces),forced_relocated_selector_phases_observed=False,trace_is_not_all_consumers_certificate=True,certified_reusable_bytes=0)
    atomic_json(folder/'analysis.json',out);return out

def main():
    rows=[analyze_case(p) for p in sorted((OUT/'windows').iterdir()) if p.is_dir()];atomic_json(OUT/'windows-analysis.json',dict(rows=rows,all_passed=all(r['status']=='functional-and-lifecycle-passed' for r in rows),certified_bytes=0,init_savings_do_not_include_already_active_LEA_savings=True));print([(r['case'],r['status'],len(r.get('selector_calls',[]))) for r in rows],flush=True)
if __name__=='__main__':main()
