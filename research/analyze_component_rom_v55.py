"""Component timing and explicit hardware-debug counterexamples, no NT4 admission."""
from v55_common import *
from analyze_system_routes_v55 import describe,quantile
from collections import defaultdict
import statistics,random

def main(name):
    folder=OUT/'native-components'/name;plan=read(OUT/'native-components/PIT-predeclared.json')
    result=read(folder/'reports/rom/result.json');assert result['marker']=='0x55c0d00d'and result['records_completed']==len(plan['rows'])
    cpu=result['effective_cpu_model'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000
    assert cpu['multiplier']==1 and cpu['bus_hz']==40000000 and cpu['cpu_use_dynarec']==0 and cpu['cpu_debug_regs_486']==0
    assert result['reset_EDX']=='0x308'
    events=[json.loads(s)for s in(folder/'PIT-boundaries.jsonl').read_text().splitlines()]
    assert len(events)==len(plan['rows'])*2 and all(e['type']=='event'and e['fault']==0 for e in events)
    values=[];groups=defaultdict(list);clockerrors=[]
    for spec,row in zip(plan['rows'],result['rows']):
        n=spec['n'];case=spec['case'];assert row[1:4]==[n,case,spec['variant']]and row[7]==0
        assert row[0]==(row[8]-row[9])&65535 and row[0]>0
        assert row[4:7]==([n*(n-1)//2,n,0]if case==1 else[n,0,0])
        begin,end=events[spec['id']*2:spec['id']*2+2]
        assert [begin['pc'],end['pc']]==[b['pc']for b in plan['boundaries']]
        assert begin['id']==0 and end['id']==1 and begin['cpl']==end['cpl']==0
        model=end['tsc']-begin['tsc'];pit=row[0]*40000000/1193182
        assert 0<model<65536*40000000/1193182
        assert abs(model-pit)<=max(250,model*.02),(spec,model,pit)
        clockerrors.append(dict(id=spec['id'],model_boundary_cycles=model,PIT_cycles_including_clock_edges=pit,error=pit-model))
        value=dict(**spec,ticks=row[0],cycles=pit/n,checksum=row[4],final_low=row[5],final_high=row[6])
        values.append(value);groups[(case,n,spec['pair'],spec['order'],spec['group'])].append(value)
    contrasts=[]
    for (case,n,pair,order,group),v in sorted(groups.items()):
        v.sort(key=lambda r:r['part']);assert[r['part']for r in v]==[0,1,2,3]
        if pair==0:delta=statistics.mean(r['cycles']for r in v if r['variant']==0)-statistics.mean(r['cycles']for r in v if r['variant']==1)
        else:delta=(v[0]['cycles']+v[3]['cycles']-v[1]['cycles']-v[2]['cycles'])/2
        contrasts.append(dict(case=case,n=n,pair=pair,order=order,group=group,cycles=delta))
    rng=random.Random(plan['bootstrap_seed']);cells=[]
    for case in range(3):
        for n in plan['lengths']:
            ab=[v['cycles']for v in contrasts if(v['case'],v['n'],v['pair'])==(case,n,0)]
            aa=[abs(v['cycles'])for v in contrasts if(v['case'],v['n'])==(case,n)and v['pair']in[1,2]]
            assert len(ab)==16 and len(aa)==32
            boot=[statistics.median(rng.choices(ab,k=len(ab)))for _ in range(plan['bootstrap_draws'])]
            med=statistics.median(ab);lo,hi=quantile(boot,.025),quantile(boot,.975);p95=quantile(aa,.95)
            gates=dict(median_over_one_cycle=med>1,lower95_over_one_cycle=lo>1,
                positive_fraction_at_least_90pct=sum(x>0 for x in ab)/len(ab)>=.9,AA_and_BB_p95_below_half_saving=p95<med/2)
            cells.append(dict(case=case,case_name=plan['case_names'][case],n=n,
                original_cycles=describe([v['cycles']for v in values if(v['case'],v['n'],v['pair'],v['variant'])==(case,n,0,0)]),
                candidate_cycles=describe([v['cycles']for v in values if(v['case'],v['n'],v['pair'],v['variant'])==(case,n,0,1)]),
                median_saving_cycles=med,bootstrap95=[lo,hi],AA_BB_absolute_p95=p95,
                AB_contrasts=ab,all_AA_BB_absolute_contrasts=aa,gates=gates,
                component_saving_gate_passed=all(gates.values())if case!=2 else False,
                cold_penalty_cycles=-med if case==2 else None))
    debug=result['debug_counts'];assert debug==[0,1,2,1],debug
    assert all(result['debug_DR6'][i]&1 for i in[1,2,3])
    assert result['debug_EIPs'][1]==0x14608
    fast=next(c for c in cells if(c['case'],c['n'])==(0,4096));cold=next(c for c in cells if(c['case'],c['n'])==(2,4096))
    threshold=cold['cold_penalty_cycles']/(fast['median_saving_cycles']+cold['cold_penalty_cycles'])
    emit('native-components/'+name+'-analysis.json',dict(passed_integrity=True,plan_sha256=sha(OUT/'native-components/PIT-predeclared.json'),
        source_result_sha256=sha(folder/'reports/rom/result.json'),boundary_trace_sha256=sha(folder/'PIT-boundaries.jsonl'),
        CPU=cpu,all_samples=values,contrasts=contrasts,cells=cells,clock_checks=clockerrors,
        debug_counts=debug,debug_EIPs=result['debug_EIPs'],debug_DR6=result['debug_DR6'],
        CPU_cache_new_read_adds_hardware_debug_trap=True,AddLarge_deleted_read_removes_hardware_debug_trap=True,
        unconditional_debug_equivalence_rejected_for_both_candidates=True,
        cache_positive_fraction_break_even_component_estimate=threshold,
        actual_eligible_cache_state_frequency_required_before_accumulated_saving=True,
        component_scope='Protected-mode CPL0 paging-off low ordinary RAM, IRQ disabled, native386 model40MHz; same invoke/checksum overhead retained; selected code placements',
        not_NT4_API_or_OS_performance=True,physical_386_hardware_not_tested=True,
        normal_math_and_component_speed_do_not_close_debug_fault_memory_epoch_or_integration=True,
        candidates_admitted=False,system_integrated=False,global_OS_saving_confirmed=False))
    for c in cells:print(c['case_name'],'N',c['n'],'saving',round(c['median_saving_cycles'],4),'AA/BB95',round(c['AA_BB_absolute_p95'],4),'gate',c['component_saving_gate_passed'],flush=True)
    print('Hardware-debug negatives:',debug,'both unconditional candidates rejected; cache component break-even positive fraction',threshold,flush=True)

if __name__=='__main__':main(sys.argv[1])
