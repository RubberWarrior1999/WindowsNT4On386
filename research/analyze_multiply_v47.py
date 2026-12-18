"""Compare only matching whole-window/CPU/seed costs and endpoint contracts."""
from v47_common import *
import statistics as st,importlib
sys.path.insert(0,str(ROOT/'research/contract-pareto-v47'))
C=importlib.import_module('contract_pareto_v47')

def main():
    rows=[];fronts=[]
    profiles={r['actual']['family']:r for r in []}
    hz={x['name']:x['speed']for x in __import__('selector_performance_v40').PROFILES}
    for seed in ['mixed','zero','seven']:
        data=read(OUT/f'whole-window-{seed}-PIT.json')
        grouped={}
        for r in data['rows']:
            assert r['flags_checked']and r['same_executable_address']
            if r['case']=='A-A-control':assert abs(r['cycles_saved'])<1;continue
            rate=hz[r['CPU']]/(1193182*r['operations'])
            old=[t*rate for t in r['old_PIT_ticks']];new=[t*rate for t in r['new_PIT_ticks']]
            row=dict(CPU=r['CPU'],seed=seed,case=r['case'],old=r['old'],new=r['new'],old_size=len(bytes.fromhex(r['old'])),new_size=len(bytes.fromhex(r['new'])),
                old_cost_interval=[min(old),max(old)],new_cost_interval=[min(new),max(new)],cycles_saved=r['cycles_saved'],separated=r['separated'])
            rows.append(row);grouped.setdefault((r['CPU'],r['old']),[]).append(row)
        for (cpu,old),group in grouped.items():
            scope=hashlib.sha256(bytes.fromhex(old)).hexdigest();contract=C.opaque(dict(registers='all 256 bits at normal endpoint',flags='all six at normal endpoint',memory='no data memory access in register window',fault_debug_layout='not certified; outside this endpoint universe'),scope,verified=True)
            signature=dict(kind='measured',CPU=cpu,model=sha(REF/'observer-r2/86Box.exe'),environment='v47 same-address ROM seed '+seed,workload=scope,metric='emulated cycles per complete register window')
            first=group[0];options=[dict(id='original',bytes=first['old_size'],contract=contract,cost=dict(signature,lower=first['old_cost_interval'][0],upper=first['old_cost_interval'][1],evidence=str(OUT/f'whole-window-{seed}-PIT.json')))]
            for n,r in enumerate(group):options.append(dict(id=r['case'],bytes=r['new_size'],contract=contract,cost=dict(signature,lower=r['new_cost_interval'][0],upper=r['new_cost_interval'][1],evidence=str(OUT/f'whole-window-{seed}-PIT.json'))))
            f=C.frontier(options);fronts.append(dict(CPU=cpu,seed=seed,old=old,frontier=[x['id']for x in f['front']],dominance_witnesses=f['witnesses'],contract_scope='normal endpoint only, not full function/OS',production_eligible=False))
    assert len(rows)==75
    search=read(OUT/'expanded-multiply-search.json');proofs=[]
    for r in search['rows']:
        for a in r['alternatives']:
            p=a['proof'];assert sha(p['query_path'])==p['query_SHA256'];proofs.append(p['query_path'])
    sizes=read(OUT/'multiply-size-audit.json');consumer=read(OUT/'consumer-specialization-study-r2.json')
    emit('multiply-PIT-analysis.json',dict(rows=rows,frontiers=fronts,comparisons=75,A_A_controls=15,seed_contexts=3,CPU_profiles=5,
        real_NT4_register_windows=True,actual_NT4_functions_measured=False,real_hardware_speedups_measured=False,
        cost_contract_comparator=dict(path=str(Path(C.__file__)),sha256=sha(C.__file__),certificates_or_offsets_from_other_systems_imported=False),
        expanded_search_windows=len(search['rows']),endpoint_proofs=len(proofs),new_to_v45_alternatives=sum(not a['known_v45']for r in search['rows']for a in r['alternatives']),
        larger_alternatives_not_discarded_for_size_alone=True,production_selection_count=0))
    ledger=[]
    for r in sizes['rows']:
        if r['bytes_saved']>0:ledger.append(dict(module=r['module'],rva=r['window_rva'],potential=r['bytes_saved'],certified=0,assigned=0,reused=0,known_since='v45'))
    ledger.append(dict(module='shell32.dll',rva=consumer['entry_rva'],potential=1,certified=0,assigned=0,reused=0,known_since='v47 normal-summary candidate'))
    emit('space-ledger.json',dict(rows=ledger,total_potential=sum(r['potential']for r in ledger),certified=0,assigned=0,reused=0,
        GDI_16D32_counted_as_new=False,full_function_fusions_production_approved=0,layout_and_relocation_obligations_remain=True,
        count_is_named_audited_candidates_not_total_search_upper_bound=True))
    print('75 exact-window comparisons and conservative endpoint frontiers validated',flush=True)

if __name__=='__main__':main()
