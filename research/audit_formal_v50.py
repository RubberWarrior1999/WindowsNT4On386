"""Targeted dependency and nonvacuity audit, not blanket recertification."""
from formal_guard_v50 import *
import ast
import importlib.util


def main():
    sources = [ROOT.parent/'superopt-shared-ssa-v61/stack_liveness.py',
               ROOT.parent/'xp386-port/formal_guard_v56.py',
               ROOT.parent/'win2000-386-plan/finalize_dxt_lanes_v63.py']
    snapshots = []
    for source in sources:
        path = OUT/'methods'/source.name
        put(path, source.read_bytes())
        snapshots.append(dict(source=str(source), sha256=sha(path), snapshot=str(path)))
    spec = importlib.util.spec_from_file_location('NT4_v50_stack', OUT/'methods/stack_liveness.py')
    stack = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stack)
    problem = dict(identity=dict(project='NT4-v50-regression', image_sha256='0'*64, CPU='Am386DX40', contract='Performance'),
                   residual_writes=[dict(address='esp', width=4)],
                   precondition=['and', ['eq', 'esp', 0], ['ne', 'esp', 0]], paths=[], CFG_closed=True)
    contradictory = stack.analyze(problem, z3)
    assert contradictory['entry_domain_status'] == 'unsat' and not contradictory['functional_contract_ready']
    x = z3.BitVec('v50_entry', 32)
    regression = prove('contradictory-domain-regression', z3.And(x == 0, x != 0), x+1 != x+1)
    assert not regression['accepted'] and regression['status'] == 'REJECTED_UNSAT_DOMAIN'
    negative = prove('SAT-counterexample-regression', z3.BoolVal(True), x+1 != x)
    assert negative['status'] == 'COUNTEREXAMPLE'
    class UnknownSolver:
        def __init__(self): self.inner = z3.Solver()
        def __getattr__(self, name): return getattr(self.inner, name)
        def check(self): return z3.unknown
        def reason_unknown(self): return 'injected timeout/unknown admission regression'
    unknown = prove('UNKNOWN-domain-regression', z3.BoolVal(True), x != x,
                    solver_factory=UnknownSolver)
    assert not unknown['accepted'] and unknown['status'] == 'PENDING_UNKNOWN_DOMAIN'
    owner_a, owner_b = z3.BitVecs('v50_owner_a v50_owner_b', 32)
    domain = z3.And(owner_a != 0, owner_b != 0, owner_a != owner_b)
    after_a = z3.If(z3.BitVecVal(0, 32) == 0, owner_a, 0)
    exclusion = prove('GDI-atomic-two-owners', domain, after_a == 0)
    assert exclusion['accepted']
    # Both readers can see zero before either store: a plain-store replacement
    # admits two owners. Keep the successful counterexample, not an UNSAT label.
    broken = prove('GDI-zero-snapshot-plain-store', domain,
                   z3.And(z3.BitVecVal(0,32) == 0, z3.BitVecVal(0,32) == 0))
    assert broken['status'] == 'COUNTEREXAMPLE'
    prior = read(PREV/'entry-information-contract.json')['query']
    assert sha(prior['path']) == prior['sha256']
    original = z3.Solver()
    original.from_file(prior['path'])
    AddRef = prove('AddRef-v49-unconditional-entry-flags', z3.BoolVal(True), z3.And(*original.assertions()))
    assert AddRef['accepted']
    rechecked, seen = [], set()
    catalog = read(ROOT/'performance-v47/multiply-size-audit.json')
    for row in catalog['rows']:
        proof = row['proof']
        assert proof['precondition'] == 'true' and proof['precondition_feasible'] is True
        query = Path(proof['query_path'])
        assert sha(query) == proof['query_SHA256']
        if query in seen:
            continue
        seen.add(query)
        solver = z3.Solver()
        solver.from_file(str(query))
        record = prove('historical-register-window-'+str(len(rechecked)), z3.BoolVal(True), z3.And(*solver.assertions()))
        rechecked.append(dict(original_query=str(query), original_sha256=sha(query), **record))
    direct = []
    for source in sorted(ROOT.glob('*.py')):
        if 'v50' in source.name:
            continue
        text = source.read_text(encoding='utf-8-sig', errors='replace')
        if 'stack_liveness' in text:
            direct.append(dict(path=str(source), sha256=sha(source)))
    emit('formal-audit.json', dict(passed=True, methodology_snapshots=snapshots,
         contradictory_shared_model=contradictory, regressions=[regression, negative, unknown],
         GDI_atomic_protocol=exclusion, GDI_plain_store_counterexample=broken, AddRef=AddRef,
         historical_bindings=len(catalog['rows']), distinct_historical_queries=rechecked,
         direct_top_level_historical_stack_consumers=direct,
         source_unconditional_domain_review='synth_x86_perf_v61.prove checks state difference without contextual antecedents; true-domain claims retained only in this selected register-window corpus',
         all_historical_certificates_revalidated=False, indirect_dependency_audit_complete=False,
         historical_contextual_models_without_domain_gate_remain_pending=True,
         integration_approved=False))
    print('v50 formal audit:', len(rechecked), 'selected historical queries;', len(catalog['rows']),
          'bindings; SAT/UNSAT/UNKNOWN admission regressions and GDI counterexample preserved', flush=True)


if __name__ == '__main__':
    main()
