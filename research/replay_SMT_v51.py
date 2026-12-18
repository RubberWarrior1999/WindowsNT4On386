"""Fresh replay without turning counterexamples or unknowns into certificates."""
from v51_common import *
import z3,time

def main():
    expected={}
    def visit(value):
        if isinstance(value,dict):
            if {'path','sha256','status'}<=value.keys()and value['status']in['sat','unsat','unknown']:
                p=Path(value['path'])
                if p.suffix=='.smt2'and p.resolve().is_relative_to(OUT.resolve()):
                    item=dict(sha256=value['sha256'],expected=value['status'])
                    assert str(p)not in expected or expected[str(p)]==item
                    expected[str(p)]=item
            for item in value.values():visit(item)
        elif isinstance(value,list):
            for item in value:visit(item)
    for path in sorted(OUT.rglob('*.json')):
        if path.name=='SMT-fresh-replay.json':continue
        visit(read(path))
    for name,status in [('domain','sat'),('equivalence','unsat'),('altered-scale','sat'),('reversed-compare','sat')]:
        p=OUT/'SMT/GDI-independent-v51-r2'/(name+'.smt2')
        expected[str(p)]=dict(sha256=sha(p),expected=status)
    rows=[]
    for filename,item in sorted(expected.items()):
        path=Path(filename);assert sha(path)==item['sha256']
        solver=z3.Solver();solver.set(timeout=30000);solver.from_string(path.read_text())
        start=time.perf_counter();status=str(solver.check());elapsed=time.perf_counter()-start
        row=dict(path=filename,sha256=item['sha256'],original_status=item['expected'],fresh_status=status,
            seconds=elapsed,timeout_ms=30000,unknown_reason=solver.reason_unknown()if status=='unknown'else None,
            witness=solver.model().sexpr()[:8000]if status=='sat'else None,witness_display_limit=8000)
        rows.append(row)
        assert item['expected']=='unknown'or status==item['expected'],row
    assert len(rows)>=20
    emit('SMT-fresh-replay.json',dict(passed=True,z3=z3.get_version_string(),formulas=len(rows),
        rows=rows,counterexamples_retained=True,original_unknowns_retained=True,
        cached_result_not_used_as_proof=True,system_integration=False))
    print('Fresh SMT replay:',len(rows),'formulas; SAT counterexamples retained, required results reproduced',flush=True)

if __name__=='__main__':main()
