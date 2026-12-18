from v41_common import *
from analyze_extended_selectors_v40 import last_trace
from analyze_selector_v40 import phase
import collections

def main():
    rows=[]
    for folder in sorted((OUT/'windows').iterdir()):
        if not (folder/'analysis-v41.json').exists():continue
        case=read(folder/'analysis-v41.json');points=read(folder/'clock-all.json')['points'];frames={}
        for file in folder.glob('clock-all.txt.clock.*.jsonl'):
            t=last_trace(file)
            if not t:continue
            for e in t['events']:
                q=points[e['id']]
                if q['image'] not in ['user32.dll','USER32-alias-A']:continue
                key=(q['image'],e['cr3']);at=q['rva']
                if at==0x4f120:frames[key]=dict(start=e,last=e,active=None,last_phase=phase(at,None),op=collections.Counter(),inclusive=collections.Counter())
                if key not in frames:continue
                f=frames[key]
                if not 0<=f['start']['esp']-e['esp']<=128:continue
                f['inclusive'][f['last_phase']]+=e['tick']-f['last']['tick']
                if at==0xa306 and e['esp']==f['start']['esp']:
                    rows.append(dict(case=folder.name,CPU=case['CPU'],module=q['image'],CR3=e['cr3'],reason=f['start']['stack'][2] if f['start']['stack'] else None,inclusive_cycles=e['tick']-f['start']['tick'],opcode_debit=sum(f['op'].values()),phase_opcode_debits=dict(f['op']),phase_inclusive_intervals=dict(f['inclusive']),trace_overflow=t['overflow'],complete_local_entry_to_exit=True,complete_trace_coverage=t['overflow']==0,COW_cycles_separately_measured=None));del frames[key];continue
                ph=phase(at,f['active'])
                if ph in ['prepare page protection','restore page protection']:f['active']=ph
                if e['opcode_cycles']>=0:f['op'][ph]+=e['opcode_cycles']
                f['last']=e;f['last_phase']=ph
    emit('USER32-phase-costs.json',dict(rows=rows,exclusive_metric='opcode debit only; outer-loop fetch/interrupt/exception overhead excluded',inclusive_metric='checkpoint model elapsed cycles',COW_service_not_isolated_from_fault_and_scheduling_time=True,not_windows_boot_speedup=True))
    print(len(rows),'completed USER32 phase observations; incomplete trace coverage remains marked',flush=True)
if __name__=='__main__':main()
