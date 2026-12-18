from v48_common import *
import z3,zipfile

def main():
    assert read(OUT/'recovery-analysis.json')['passed']==192
    assert read(OUT/'RF-extended-analysis.json')['official_ordinary_completion_discrepancy_confirmed']
    assert read(OUT/'pretrace-unit-result.json')['qualification_passed']
    assert read(OUT/'real-operand-analysis.json')['total_attempts']>0
    assert len(read(OUT/'priority-timing-analysis.json')['rows'])==2
    library=read(OUT/'contracts/library.json')
    for r in library['contracts'].values():assert sha(ROOT/r['path'])==r['sha256']
    seen=set();results=[]
    for row in read(OUT/'profile-priority-multiply-search.json')['rows']:
        for a in row['proved']:
            p=a['proof'];path=Path(p['query_path'])
            if not path.is_absolute():path=ROOT/path
            assert sha(path)==p['query_SHA256']
            if path in seen:continue
            seen.add(path);solver=z3.Solver();solver.from_file(str(path));solver.set(timeout=10000);r=str(solver.check());assert r=='unsat'
            results.append(dict(query=str(path),sha256=sha(path),result=r))
    share=read(OUT/'RF-share-package.json');assert sha(share['path'])==share['sha256']
    with zipfile.ZipFile(share['path'])as z:assert z.testzip()is None
    emit('validation.json',dict(passed=True,replayed_queries=results,recovery_cases=192,RF_cases=102,contract_objects_verified=len(library['contracts']),
        priority_boots=2,observer_unit_passed=True,source_and_journal_hashes_checked_by_analyzers=True,
        global_contracts_closed=0,installed_system_candidates=0,bytes_potential=2,bytes_certified=0,bytes_assigned=0,bytes_reused=0))
    preserve('after')
    print('v48 validation PASS',len(results),'SMT queries')
if __name__=='__main__':main()
