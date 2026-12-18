from v41_common import *
from analyze_extended_selectors_v40 import last_trace
from analyze_selector_v40 import phase
import collections,statistics

def analyze(folder):
    result=read(folder/'windows-result.json');meta=read(folder/'clock-all.json');a=result.get('loader40',[]);samples=[];pairs=[]
    for n in range(16):
        r=a[64+n*48:112+n*48]
        if not r or not r[0]:continue
        samples.append(dict(slot=n,arm='B' if r[1] else 'A',forced=bool(r[2]),status=hex(r[0]),passed=r[0]==0x40aad00d,base=r[4],winerror=r[5],callback_before=r[6],callback_loaded=r[7],callback_after_unload=r[8],callback_region_state=r[9],callback_pointer_dangling=r[8]==r[7] and r[9]==0x10000,functional=bool(r[10]),COW=bool(r[11]),read_AV=r[12],write_AV=r[13],guard_faults=r[14],concurrent_calls=r[15],load_ticks=r[16]+(r[17]<<32),unload_ticks=r[18]+(r[19]<<32),NT_statuses=[hex(v) for v in r[24:27]],raw_view_byte=r[27],second_view_byte=r[28],loaded_byte=r[29],pid=r[30]))
    freq=a[3]+(a[4]<<32) if len(a)>4 else 0
    for group in range(4):
        block=[s for s in samples if s['slot']//4==group]
        if len(block)!=4 or not all(s['passed'] for s in block):continue
        av=statistics.mean(s['load_ticks'] for s in block if s['arm']=='A');bv=statistics.mean(s['load_ticks'] for s in block if s['arm']=='B')
        pairs.append(dict(group=group,forced=block[0]['forced'],order=[s['arm'] for s in block],A_mean_load_ticks=av,B_mean_load_ticks=bv,difference_ticks=av-bv,difference_ms=1000*(av-bv)/freq,whole_loader_time_not_selector_exclusive=True))
    traces=[];calls=[];frames=collections.defaultdict(list);counts=collections.Counter();unknown=0
    module={m['module']:m for m in meta['modules'] if m.get('entry')}
    for f in folder.glob('clock-all.txt.clock.*.jsonl'):
        t=last_trace(f)
        if not t:unknown+=1;continue
        traces.append(dict(path=str(f),sha256=sha(f),epoch=t['epoch'],overflow=t['overflow'],unreadable=t['unreadable']))
        for e in t['events']:
            q=meta['points'][e['id']];name=q['image'];counts[name]+=1;key=(name,e['cr3']);m=module[name];at=q['rva']
            if q['role']=='selector' and at==m['entry']:frames[key].append(dict(start=e,exclusive=0,ops=0,aborted=0,phases=collections.Counter(),last=e))
            candidates=[frame for frame in frames[key] if 0<=frame['start']['esp']-e['esp']<=128]
            if len(candidates)!=1:continue
            frame=candidates[0]
            if q['role']=='selector':
                if e['opcode_cycles']>=0:frame['exclusive']+=e['opcode_cycles']
                else:unknown+=1
                frame['ops']+=1;frame['aborted']+=not e['retired']
                ph=phase(at,None) if name in ['user32.dll','USER32-alias-A'] else ('copy' if 'movsb' in q.get('asm','') else 'CPU detection' if 'cpuid' in q.get('asm','') or '0x40000' in q.get('asm','') or '0x200000' in q.get('asm','') else 'other selector instruction')
                frame['phases'][ph]+=max(0,e['opcode_cycles'])
            finished=q['role']=='original-entry' and e['esp']==frame['start']['esp']
            returned=not m['finish'] and q.get('asm','').startswith('ret ') and e['retired'] and frame['start']['stack'] and e['after_pc']==frame['start']['stack'][0] and e['esp']==frame['start']['esp']
            if finished or returned:
                calls.append(dict(module=name,CR3=e['cr3'],start_tick=frame['start']['tick'],reason=frame['start']['stack'][2] if frame['start']['stack'] and name in ['user32.dll','USER32-alias-A','gdi32.dll','msvcrt.dll'] else None,inclusive_cycles=e['tick']-frame['start']['tick'] if finished else None,exclusive_opcode_debit=frame['exclusive'],opcode_count=frame['ops'],aborted_dispatches=frame['aborted'],phase_opcode_debits=dict(frame['phases']),original_entry_reached=finished,return_target_verified=bool(returned),fetch_interrupt_and_exception_overhead_not_in_exclusive=True,COW_service_time_not_separately_attributed=True));frames[key].remove(frame)
    full=len(samples)==16 and all(s['passed'] and s['COW'] and s['read_AV']==s['write_AV']==s['guard_faults']==1 and s['concurrent_calls']==512 for s in samples) and a[0]==0x40aad00d and a[40]==0 and a[43]==1
    data=dict(case=folder.name,CPU=result['CPU_requested'],CPU_qualified=result['CPU_qualified'],invisible=result['invisible'],system_workload=result.get('expanded_workload'),bugcheck=result.get('bugcheck'),lifecycle_passed=full,child_exit=a[40] if len(a)>40 else None,samples=samples,QPC_frequency=freq,balanced_blocks=pairs,calls=calls,checkpoint_counts=dict(counts),traces=traces,unknown_or_negative_cycle_observations=unknown,open_frames=sum(map(len,frames.values())),unobserved_modules=[m['module'] for m in meta['modules'] if not counts[m['module']]],prolonged_stability=False,all_code_readers_closed=False,certified_bytes=0,production_eligible=False)
    put(folder/'analysis-v41.json',(json.dumps(data,indent=2)+'\n').encode());return data

def main():
    rows=[]
    for folder in sorted((OUT/'windows').iterdir()):
        if (folder/'windows-result.json').exists():rows.append(read(folder/'analysis-v41.json') if (folder/'analysis-v41.json').exists() else analyze(folder))
    print([(r['case'],r['lifecycle_passed'],len(r['samples']),len(r['calls'])) for r in rows],flush=True)
if __name__=='__main__':main()
