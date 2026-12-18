"""Final checks of declared observations; negative results are not waived."""
from v47_common import *
import z3 as z,zipfile

def main():
    domains=read(OUT/'domain-analysis.json');repeat=read(OUT/'domain-repeat-analysis.json')
    assert domains['normal_cases_total']==360 and domains['fault_cases_total']==126
    assert repeat['normal_cases']==180 and repeat['fault_cases']==63
    assert all(r['complete_fault_context_differences']==15 for r in domains['rows']+[repeat])
    assert not repeat['A_A_control_within_one_cycle'] and repeat['coarse_gain_exceeds_control_noise']
    assert repeat['shared_increment_returns_unique']==1024
    for a,b in zip(domains['rows'][0]['timings'],repeat['timings']):assert a==b
    contract=read(OUT/'Interlocked-composition-contract-r2.json');consumer=read(OUT/'consumer-specialization-study-r2.json')
    queries={}
    def walk(x):
        if isinstance(x,dict):
            if 'path'in x and 'sha256'in x and 'result'in x:queries[x['path']]=(x['sha256'],x['result'])
            for v in x.values():walk(v)
        elif isinstance(x,list):
            for v in x:walk(v)
    walk(contract);walk(consumer);replays=[]
    for path,(wanted,answer)in queries.items():
        assert sha(path)==wanted;s=z.Solver();s.set(timeout=30000);s.from_string(Path(path).read_text());got=str(s.check());assert got==answer,(path,got,answer)
        replays.append(dict(path=path,result=got,sha256=wanted))
    pit=read(OUT/'multiply-PIT-analysis.json');assert pit['comparisons']==75 and pit['A_A_controls']==15 and pit['production_selection_count']==0
    assert read(OUT/'multiply-size-audit.json')['same_size']==52 and read(OUT/'multiply-size-audit.json')['shorter']==1
    assert read(OUT/'space-ledger.json')['certified']==read(OUT/'space-ledger.json')['assigned']==read(OUT/'space-ledger.json')['reused']==0
    rf=read(OUT/'RF-attribution.json');assert rf['Windows_and_observer_independent']and not rf['complete_fix_certified']and not rf['NT4_modified_to_mask_RF']
    package=read(OUT/'RF-share-package.json');assert sha(package['path'])==package['sha256']and not package['posted']
    with zipfile.ZipFile(package['path'])as zf:assert zf.testzip()is None
    guarded=read(OUT/'deferred-and-guarded-work.json');assert not guarded['Windows95']['executed']and not guarded['stability']['variant_longrun_started']
    assert not guarded['RAS']['scheduler_modified']and not guarded['RAS']['CMPXCHG8B_handler_weakened']
    preserve('after')
    emit('validation.json',dict(passed=True,normal_cases=540,fault_cases=189,complete_fault_context_differences=45,
        shared_history_return_values_checked=3072,SMT_replays=replays,ROM_window_comparisons=75,ROM_A_A_controls=15,
        noisy_Interlocked_A_A_control_retained=True,exact_Interlocked_cycle_gain_certificate=False,
        initial_compile_failure_and_failed_persistence_attempt_retained=True,
        initial_abstract_consumer_summary_not_counted_as_implementation_certificate=True,
        current_consumer_summary='decoded normal paths, conditional API contract, dead outgoing stack cells excluded',
        protected_references=54,global_export_certificates=0,OS_consumer_integrations=0,new_private_component_implementations=3,
        new_ISO=False,Windows95_executed=False,RF_package_shared_externally=False))
    print('v47 validation PASS: 540 normal, 189 fault cases, 75 whole-window PIT pairs; full export contract remains open',flush=True)

if __name__=='__main__':main()
