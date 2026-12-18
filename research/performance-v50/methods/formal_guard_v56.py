"""A satisfiable input domain is mandatory before accepting a theorem."""
from pathlib import Path
import hashlib,json,sys
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R/'arithmetic-tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import z3 as z

def prove(precondition,violation,timeout_ms=3000,solver_factory=None):
    factory=solver_factory or z.Solver
    def query(formula):
        solver=factory();solver.set(timeout=timeout_ms);solver.add(formula)
        raw=solver.to_smt2();answer=solver.check();status=str(answer)
        return dict(status=status,query=raw,sha256=hashlib.sha256(raw.encode()).hexdigest(),
            model=str(solver.model()) if status=='sat' else None,
            unknown_reason=solver.reason_unknown() if status=='unknown' else None)
    domain=query(precondition)
    result=dict(entry_domain=domain,accepted=False,scope='This explicit normal-state theorem only')
    if domain['status']!='sat':
        result['status']='REJECTED_UNSAT_ENTRY' if domain['status']=='unsat' else 'PENDING_UNKNOWN_ENTRY'
        return result
    counter=query(z.And(precondition,violation));result['counterexample_query']=counter
    result['accepted']=counter['status']=='unsat'
    result['status']='PROVED_NONVACUOUS' if result['accepted'] else 'COUNTEREXAMPLE' if counter['status']=='sat' else 'PENDING_UNKNOWN_THEOREM'
    return result
