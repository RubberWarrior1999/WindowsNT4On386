"""Retain failed aggregate attempt; recover only the small separation query status."""
from v58_common import *
import z3

def main():
    failed=ROOT/'prove_NT4_trapframe_prefix_v58.py';put(OUT/'exceptions/save-prefix-r1-source.py',failed.read_bytes())
    paths=sorted((OUT/'SMT').glob('NT4Save58*/*.smt2'))
    emit('exceptions/save-prefix-r1-guard-failure.json',dict(time_UTC=utcnow(),source_sha256=sha(failed),exit_code=1,
        error='Aggregate assertion failed: at least one proof was not accepted. Original caller did not persist per-query result records before the assertion.',
        query_files=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p))for p in paths],
        original_individual_solver_statuses='NOT_SERIALIZED; do not invent SAT/UNSAT/UNKNOWN classifications',
        old_combined_field_queries_not_replayed=True,no_native_or_system_candidate_affected=True))
    name='NT4Save58-hardware-and-save-prefix-stack-versus-live-helper-context';records=[]
    for part in ['entry-domain','violation']:
        path=OUT/'SMT'/name/(part+'.smt2');solver=z3.Solver();solver.set(timeout=10000);solver.from_file(str(path));status=str(solver.check())
        records.append(dict(part=part,path=str(path.relative_to(ROOT)),sha256=sha(path),status=status,unknown_reason=solver.reason_unknown()if status=='unknown'else None,witness=str(solver.model())if status=='sat'else None))
    emit('exceptions/save-prefix-r1-separation-status-recovery.json',dict(time_UTC=utcnow(),queries=records,
        accepted=records[0]['status']=='sat'and records[1]['status']=='unsat',
        why_status_recovery='Only this small existing query is rerun because the failed aggregate guard lost the original classification; no accepted certificate is assumed.',
        original_SMT_bytes_unchanged=True,combined_field_queries_not_replayed=True))
    print('Old small separation status recovered',[(r['part'],r['status'])for r in records],'; combined attempts retained unclassified',flush=True)

if __name__=='__main__':main()
