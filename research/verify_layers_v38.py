"""Revalidate frozen references and immutable proof objects without editing them."""
from superopt_v37 import ROOT,atomic_json,core,z
from cache_cas_v35 import Store
from pathlib import Path
import json,hashlib,sys
OUT=ROOT/'superopt-v38'
def preservation():
    old=json.loads((ROOT/'superopt-v36/preservation.json').read_text());rows=[]
    for r in old['checks']:
        path=Path(r['path']);h=hashlib.sha256()
        with path.open('rb') as f:
            for chunk in iter(lambda:f.read(4*1024*1024),b''):h.update(chunk)
        actual=h.hexdigest();rows.append(dict(path=str(path),expected_sha256=r['sha256'],actual_sha256=actual,verified=actual==r['sha256']))
    assert all(r['verified'] for r in rows)
    atomic_json(OUT/'preservation.json',dict(passed=True,checks=rows,ISO_and_strict_references_unchanged=True,previous_source_VM_unchanged=True,no_media_deleted=True));print('Preservation PASS',len(rows),flush=True)
def proofs():
    files=[ROOT/'superopt-v37'/n for n in ['search.json','focused-SSA.json','exact-all-catalog.json','runtime-variant-r2.json']]+[OUT/'exact-all-catalog.json',OUT/'runtime-variant-layers.json'];artifacts={};proved=[]
    def walk(v):
        if isinstance(v,dict):
            if v.get('proved') and 'immutable_artifacts' in v:
                assert Store.validate(v['immutable_artifacts']);proved.append(v['cache_key'])
            if isinstance(v.get('path'),str) and isinstance(v.get('sha256'),str):
                path=Path(v['path'])
                if path.is_file():assert core.sha(path.read_bytes())==v['sha256'];artifacts[str(path)]=v['sha256']
            for x in v.values():walk(x)
        elif isinstance(v,list):
            for x in v:walk(x)
    for f in files:walk(json.loads(f.read_text()))
    focused=json.loads((ROOT/'superopt-v37/focused-SSA.json').read_text());checks=[]
    selected=[(focused['known_bits_1940']['range_proof'],'unsat'),(focused['known_bits_1940']['SMT_counterexample'],'sat'),(focused['alternative_flag_contract_1896']['SMT'],'unsat')]+[(r['SMT'],'unsat') for r in focused['DIV_IDIV_method_regressions']]
    for a,status in selected:
        solver=z.Solver();solver.set(timeout=10000);solver.from_string(Path(a['path']).read_text());result=str(solver.check());assert result==status;checks.append(dict(sha256=a['sha256'],expected=status,actual=result))
    atomic_json(OUT/'proof-validation.json',dict(passed=True,proof_contracts=len(set(proved)),immutable_artifacts_validated=len(artifacts),fresh_solver_replays=checks,historical_proofs_not_overwritten=True));print('Proof artifacts and fresh solver replays PASS',len(artifacts),flush=True)
if __name__=='__main__':{'preservation':preservation,'proofs':proofs}[sys.argv[1]]()
