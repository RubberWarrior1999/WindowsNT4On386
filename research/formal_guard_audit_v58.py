"""Versioned proof guard that persists every status before caller assertions."""
from v58_common import *
from formal_guard_v58 import prove as original_prove

def prove(name,precondition,violation,timeout_ms=10000,solver_factory=None):
    result=original_prove(name,precondition,violation,timeout_ms=timeout_ms,solver_factory=solver_factory)
    emit('SMT/'+name+'/query-result.json',dict(time_UTC=utcnow(),result=result,guard_sha256=sha(Path(__file__)),
        underlying_guard_sha256=sha(ROOT/'formal_guard_v58.py')))
    return result
