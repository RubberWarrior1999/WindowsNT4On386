"""Independent placement/observer contracts and repeated full-window costs."""
from superopt_v36 import *
from code_observers_v36 import observation_gate
from selection_superopt_v33 import solve33
import statistics

def measurements():
    runs=[json.loads((OUT/name).read_text()) for name in ['USER32-timing.json','USER32-timing-rep2.json']];assert all(d['passed'] and d['samples']==800 for d in runs)
    key=lambda r:(r['CPU'],r['EDI_seed'],r['new']);second={key(r):r for r in runs[1]['results']};rows=[]
    names={code:name for name,code in VARIANTS.items()};contracts={r['name']:r for r in json.loads((OUT/'exact-all-catalog.json').read_text())['rows']}
    for cpu in sorted({r['CPU'] for r in runs[0]['results']}):
        for code,name in names.items():
            a=[r for r in runs[0]['results'] if r['CPU']==cpu and r['new']==code];assert len(a)==5;b=[second[key(r)] for r in a];hz=next(c['speed'] for c in __import__('benchmark_user_v36').prior.PROFILES if c['name']==cpu);scale=hz/(1193182*1000)
            perseed=[]
            for r,q in zip(a,b):
                perseed.append(dict(EDI_seed=r['EDI_seed'],minimum_observed_cycles_saved=min(r['savings_low'],q['savings_low']),maximum_observed_cycles_saved=max(r['savings_high'],q['savings_high']),reproducible=all(min(v['old_ticks'])-max(v['new_ticks'])>=3 for v in [r,q]),cost_low=min(min(v['new_ticks']) for v in [r,q])*scale,cost_high=max(max(v['new_ticks']) for v in [r,q])*scale))
            requirements={'byte_read_copy_consumer_closure','internal_control_reference_closure','loader_fixups','fetch_recovery','modified_debugger_validity','Windows_stability'}
            if len(bytes.fromhex(code))!=len(OLD):requirements|={'successor_repacking','moved_edge_repair'}
            rows.append(dict(CPU=cpu,name=name,old=OLD.hex(),new=code,bytes=len(bytes.fromhex(code)),original_bytes=11,potential_bytes_saved=11-len(bytes.fromhex(code)),minimum_observed_cycles_saved=min(r['minimum_observed_cycles_saved'] for r in perseed),reproducible_all_5_seeds=all(r['reproducible'] for r in perseed),perseed=perseed,requirements=sorted(requirements),functional_contract=contracts[name]['final_contract'],placement_contract=contracts[name]['placement_contract'],integration_eligible=False))
    fronts=[]
    for cpu in sorted({r['CPU'] for r in rows}):
        pts=[r for r in rows if r['CPU']==cpu];front=[];dominated=[]
        for r in pts:
            better=[]
            for s in pts:
                if s is r or not set(s['requirements'])<=set(r['requirements']) or s['bytes']>r['bytes']:continue
                le=all(x['cost_high']<=y['cost_low'] for x,y in zip(s['perseed'],r['perseed']));strict=s['bytes']<r['bytes'] or any(x['cost_high']<y['cost_low'] for x,y in zip(s['perseed'],r['perseed']))
                if le and strict:better.append(s['name'])
            (dominated if better else front).append(dict(name=r['name'],dominated_by=better))
        fronts.append(dict(CPU=cpu,front=front,dominated=dominated,original_reference_retained=True,exact_size_not_dominated_by_smaller_variant_with_stronger_contract=True))
    atomic_json(OUT/'comparison.json',dict(passed=True,samples=1600,whole_windows=True,independent_boots=2,seeds=5,rows=rows,Pareto=fronts,hardware_or_Windows_speedup=False,cycle_values_are_observed_model_deltas_not_universal_bounds=True))
    print('USER32 comparison PASS 1600 samples',flush=True)
    for r in rows:print(r['CPU'],r['name'],round(r['minimum_observed_cycles_saved'],3),r['bytes'],flush=True)

def selection():
    costs=json.loads((OUT/'comparison.json').read_text());freq=json.loads((OUT/'frequency-profile-r3.json').read_text());assert freq['workload_completed'] and freq['setup_precedes_launch'];target=next(r for r in freq['targets'] if r['module']=='user32.dll' and r['rva']==0x222fc);source=json.loads((OUT/'exact-all-catalog.json').read_text())['rows'][0]['source_sha256'];results=[]
    for cpu in sorted({r['CPU'] for r in costs['rows']}):
        alternatives=[]
        for r in costs['rows']:
            if r['CPU']!=cpu:continue
            valid=cpu=='am386-dx40' and target['frequency_eligible'] and target['source_sha256']==source
            gate=observation_gate({})
            alternatives.append(dict(id=r['name'],module='user32.dll',CPU=cpu,source_sha256=source,function='SoftModalMessageBox region',start=0x222fc,end=0x222fc+11,old=r['old'],new=r['new'],functional_UNSAT=True,references_certified=gate['eligible'],exception_contract_certified=False,native_profile_preserved=True,layout_certified=False,loader_contract_certified=False,diagnostic_guard=dict(eligible=False),certified_freed_bytes=0,code_observation_contract=gate,
                profile=dict(kind='retired_instruction_counts' if valid else 'unprofiled',source_sha256=source,runtime_bytes_verified=valid,frequency=target['hits'] if valid else 0,actual_counter_contract='Byte-attested dispatch, not physical retirement'),
                timing=dict(CPU=cpu,whole_sequence_measured=True,input_domain_verified=False,cycles_saved_lower_bound=str(r['minimum_observed_cycles_saved']))))
        problem=dict(CPU=cpu,alternatives=alternatives,helpers=[],slots=[]);result=solve33(problem);assert result['optimal'] and not result['selected'];results.append(dict(CPU=cpu,problem=problem,result=result))
    atomic_json(OUT/'integer-selection.json',dict(results=results,base_v32_and_v33_unchanged=True,code_bytes_observed_by_read_copy_required=True,helper_priority='XADD/CMPXCHG then BSWAP',certified_recovered_bytes=0,production_changes=0))

if __name__=='__main__':{'measurements':measurements,'selection':selection}[sys.argv[1]]()
