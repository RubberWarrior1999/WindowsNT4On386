"""Freeze final research evidence without mutating historical objects/media."""
from close_audit_v35 import ROOT,OUT,read,sha,save
from cache_cas_v35 import STORE,Store
import ast

def main():
    for p in [ROOT/'close_audit_v35.py',ROOT/'idiv_de_regression_v35.py',ROOT/'test_idiv_regression_v35.py',ROOT/'share_instrumentation_v35.py',ROOT/'division_relations_v35.py']:
        ast.parse(p.read_text())
    cohort=read(OUT/'cohort-classification.json');verification=read(OUT/'cohort-verification.json');offsets=read(OUT/'offsets-and-priorities.json')
    assert cohort['total']==len(offsets['rows'])==634 and cohort['counts']==dict(demonstrated=225,rejected_counterexample=409,UNKNOWN=0,measured=225,semantic_filler_exclusion=31,reproducible_benefit_any_CPU=2)
    assert verification['passed'] and verification['negative_counterexamples_replayed']==409 and verification['positive_independent_contexts']==1800
    assert sum(r['file_offset'] is not None for r in offsets['rows'])==629
    selections=read(OUT/'integer-selection.json');assert len(selections['results'])==5 and all(not r['result']['selected'] for r in selections['results'])
    assert read(OUT/'IDIV-DE-regression.json')['passed'] and read(OUT/'IDIV-DE-verdict-tests.json')['passed']
    assert read(OUT/'preservation-final.json')['passed']
    files=list(ROOT.glob('*v35.py'))+list(OUT.glob('*.md'))
    for name in ['cohort-classification.json','cohort-classification.csv','cohort-verification.json','exact-all-catalog.json','contract-aware-pareto.json','offsets-and-priorities.json','offsets-and-priorities.csv','integer-problems.json','integer-selection.json','pareto-all-timing.json','pareto-all-timing-rep2.json','IDIV-DE-regression.json','IDIV-DE-verdict-tests.json','IDIV-DE-formal.json','division-engine-probe.json','shared-tooling-registration.json','frequency-profile-r5.json','workload-closure.json','preservation-final.json']:
        files.append(OUT/name)
    frozen=[dict(original=str(p),**STORE.publish(p.read_bytes())) for p in sorted(set(files))];assert Store.validate(frozen)
    save('final-evidence-manifest.json',dict(passed=True,files=frozen,classification_complete=True,production_changes=0,known_incomplete=['Five WIN32K file offsets unresolved; matching exact source image unavailable','NTVDM graphics diagnostics incomplete','No full integration certificates or Windows stability promotion','CPU microbench seed does not bound all Windows operand values'],ISO_unchanged=True))
    print('Final immutable evidence manifest PASS:',len(frozen),'objects',flush=True)

if __name__=='__main__':main()
