"""Nonvacuous, persisted SAT-domain gate; UNKNOWN never grants admission."""
from v55_common import *
import z3


def prove(name, precondition, violation, timeout_ms=10000, solver_factory=None):
    factory = solver_factory or z3.Solver
    def query(suffix, expression):
        solver = factory()
        solver.set(timeout=timeout_ms)
        solver.add(expression)
        raw = solver.to_smt2().encode('utf-8')
        path = OUT/'SMT'/name/(suffix+'.smt2')
        put(path, raw)
        answer = str(solver.check())
        return dict(path=str(path), sha256=sha(path), status=answer,
                    witness=str(solver.model()) if answer == 'sat' else None,
                    unknown_reason=solver.reason_unknown() if answer == 'unknown' else None)
    domain = query('entry-domain', precondition)
    record = dict(name=name, entry_domain=domain, accepted=False)
    if domain['status'] != 'sat':
        record['status'] = 'REJECTED_UNSAT_DOMAIN' if domain['status'] == 'unsat' else 'PENDING_UNKNOWN_DOMAIN'
        return record
    theorem = query('violation', z3.And(precondition, violation))
    record.update(violation=theorem, accepted=theorem['status'] == 'unsat',
                  status={'unsat':'PROVED_NONVACUOUS', 'sat':'COUNTEREXAMPLE', 'unknown':'PENDING_UNKNOWN_THEOREM'}[theorem['status']])
    return record
