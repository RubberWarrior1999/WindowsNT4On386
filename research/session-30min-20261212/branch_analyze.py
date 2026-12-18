from lab import *
from analyze_system_routes_v55 import describe,quantile
from collections import defaultdict
import statistics,random

def main(kind,name):
    where='win32k-redirect-PIT/'+kind;folder=OUT/where/name;plan=read(OUT/where/'predeclared.json');r=read(folder/'reports/rom/result.json')
    assert r['marker']=='0x57f1d00d'and r['records_completed']==len(plan['rows'])
    cpu=r['effective_cpu_model'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000
    assert cpu['cpu_use_dynarec']==cpu['cpu_debug_regs_486']==0 and cpu['multiplier']==1 and cpu['bus_hz']==40000000 and r['reset_EDX']=='0x308'
    header=r['fixture_header'];assert header[0]==0xa1000000 and(header[1]&~0x60)==0x600007 and(header[2]&~0x60)==0x5007 and header[3]==0xa0000800
    assert header[4]&0x80000001==0x80000001 and header[5]==0x2000
    events=[json.loads(s)for s in(folder/'boundaries.jsonl').read_text().splitlines()]
    assert len(events)==len(plan['rows'])*2 and all(e['type']=='event'and e['fault']==0 for e in events)
    values=[];clock=[];groups=defaultdict(list)
    for spec,row in zip(plan['rows'],r['rows']):
        assert row[1:4]==[spec['n'],spec['case'],spec['variant']]
        assert row[0]==(row[8]-row[9])&65535 and row[0]>0
        seed=spec['seed'];masked=seed&0xffff7fff;v=seed|0x8000
        assert row[4]==(masked*spec['n'])&0xffffffff and row[5]==row[15]==0
        assert row[6]==0x400000 and row[7]==seed
        assert row[10]==0x33445566 and row[11]&~0x60==0x600007
        expected=2|((v>>24)&128)|(4 if (v&255).bit_count()%2==0 else 0)
        assert row[12]&~16==expected and row[13]==0x90000800 and row[14]==masked
        a,b=events[spec['id']*2:spec['id']*2+2]
        assert [a['pc'],b['pc']]==[x['pc']for x in plan['boundaries']]and a['id']==0 and b['id']==1 and a['cpl']==b['cpl']==0
        model=b['tsc']-a['tsc'];pit=row[0]*40000000/1193182
        assert 0<model<65536*40000000/1193182 and abs(model-pit)<=max(250,model*.02),(spec['id'],model,pit)
        clock.append(dict(id=spec['id'],model_cycles=model,PIT_cycles=pit,error=pit-model))
        v=dict(**spec,ticks=row[0],cycles=pit/spec['n'],model_cycles_per_call=model/spec['n']);values.append(v)
        groups[(spec['case'],spec['n'],spec['pair'],spec['order'],spec['group'])].append(v)
    common=dict(time_UTC=utcnow(),CPU=cpu,fixture_header=header,passed_integrity=True,all_rows=values,clock_checks=clock,
        source_result_sha256=sha(folder/'reports/rom/result.json'),boundary_trace_sha256=sha(folder/'boundaries.jsonl'),plan_sha256=sha(OUT/where/'predeclared.json'),
        real_paging_target_and_32bit_logic_checked=True,
        OR_defined_FLAGS_and8GPR_and_stack_checked_each_call=True,scope=plan['scope'],no_NT4_API_or_OS_speedup_or_admission=True)
    if kind=='qualification':
        assert len(values)==48;emit(where+'/'+name+'-analysis.json',dict(common,qualification_pass=True,timing_saving_not_assessed=True))
        print('WIN32K-direct paged fixture qualification passed:',len(values),'rows;3 sites x 8 seeds x 2 routes; GPR/OR-FLAGS/stack/target/PIT/CPU checked',flush=True);return
    contrasts=[]
    for (case,n,pair,order,group),v in sorted(groups.items()):
        v.sort(key=lambda x:x['part']);assert[x['part']for x in v]==[0,1,2,3]
        delta=(statistics.mean(x['cycles']for x in v if x['variant']==0)-statistics.mean(x['cycles']for x in v if x['variant']==1))if pair==0 else(v[0]['cycles']+v[3]['cycles']-v[1]['cycles']-v[2]['cycles'])/2
        contrasts.append(dict(case=case,n=n,pair=pair,order=order,group=group,cycles=delta))
    cells=[];rng=random.Random(plan['bootstrap_seed'])
    for case in range(3):
        for n in plan['lengths']:
            ab=[x['cycles']for x in contrasts if(x['case'],x['n'],x['pair'])==(case,n,0)]
            aa=[abs(x['cycles'])for x in contrasts if(x['case'],x['n'])==(case,n)and x['pair']in[1,2]]
            assert len(ab)==16 and len(aa)==32
            boot=[statistics.median(rng.choices(ab,k=len(ab)))for _ in range(plan['bootstrap_draws'])]
            med=statistics.median(ab);lo,hi=quantile(boot,.025),quantile(boot,.975);p95=quantile(aa,.95)
            gates=dict(median_over_one=med>1,lower95_over_one=lo>1,positive90=sum(x>0 for x in ab)/16>=.9,AA_BB_p95_below_half=p95<med/2)
            cells.append(dict(case=case,case_name=plan['case_names'][case],n=n,median_saving_cycles=med,bootstrap95=[lo,hi],AA_BB_p95=p95,
                original_cycles=describe([x['cycles']for x in values if(x['case'],x['n'],x['pair'],x['variant'])==(case,n,0,0)]),
                candidate_cycles=describe([x['cycles']for x in values if(x['case'],x['n'],x['pair'],x['variant'])==(case,n,0,1)]),
                contrasts=ab,controls_absolute=aa,gates=gates,redirect_only_fixture_saving_gate_passed=all(gates.values())))
    emit(where+'/'+name+'-analysis.json',dict(common,cells=cells,contrasts=contrasts,
        previous_component_result_not_reused_as_redirect_result=True,physical_silicon_not_tested=True,all_negative_results_retained=True))
    for c in cells:print(c['case_name'],'N',c['n'],'saving',c['median_saving_cycles'],'AA/BB95',c['AA_BB_p95'],'gate',c['redirect_only_fixture_saving_gate_passed'],flush=True)

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
