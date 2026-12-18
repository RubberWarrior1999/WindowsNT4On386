"""Recheck immutable proof DAGs, all634 outcomes and independent witnesses."""
from cache_cas_v35 import *
from proof_registers_v35 import pure35
from superopt_v34 import z,GPRS,core
from test_superopt_v33 import run as old_run,BITS
import types,random
run=types.FunctionType(old_run.__code__,dict(old_run.__globals__,pure=pure35),argdefs=old_run.__defaults__)

def main():
    db=connection();artifacts={};rows=db.execute('SELECT files FROM contracts').fetchall()
    for row in rows:
        files=json.loads(row[0]);assert Store.validate(files)
        for f in files:
            if f.get('kind') in ['SMT_file','lemma_file']:artifacts[f['sha256']]=f
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='semantic_contracts'").fetchone():
        for row in db.execute('SELECT files FROM semantic_contracts'):assert Store.validate(json.loads(row[0]))
    for n,a in enumerate(artifacts.values()):
        q=z.Solver();q.set(timeout=10000);q.from_string(Path(a['path']).read_text());assert q.check()==z.unsat,(a,q.reason_unknown())
        if n%250==0:print('Immutable SMT DAG replay',n,'/',len(artifacts),flush=True)
    d=json.loads((OUT/'exact-all-catalog.json').read_text());rng=random.Random(0x35634);checks=[];positive=negative=0
    for r in d['rows']:
        p=r['proof'];old,new=bytes.fromhex(r['old']),bytes.fromhex(r['new'])
        if p['status']=='sat':
            flags=2|sum(1<<BITS[f] for f,v in p['input_flags'].items() if v);assert run(old,p['counterexample'],flags)!=run(new,p['counterexample'],flags),(r['module'],r['rva'],r['new']);negative+=1
            checks.append(dict(module=r['module'],rva=r['rva'],old=r['old'],new=r['new'],counterexample_independently_replayed=True))
        elif p['proved']:
            for _ in range(8):
                values={g:rng.getrandbits(32) for g in GPRS};flags=2|(rng.getrandbits(12)&0xcd5);assert run(old,values,flags)==run(new,values,flags);positive+=1
    refs=json.loads((ROOT/'superopt-v34/reference-hashes.json').read_text())['reference'];assert all(core.sha(Path(r['path']).read_bytes())==r['sha256'] for r in refs)
    historical=json.loads((OUT/'historical-snapshot.json').read_text());assert Store.validate(historical['files'])
    atomic_json(OUT/'cohort-verification.json',dict(passed=True,current_immutable_SMT_artifacts_replayed_UNSAT=len(artifacts),all_SQLite_object_references_hash_checked=True,legacy_reference_files_unchanged=len(refs),
        historical_objects_preserved=len(historical['files']),positive_independent_contexts=positive,negative_counterexamples_replayed=negative,negative=checks,cohort_proposals=len(d['rows']),Unicorn_IDIV_extreme_not_executed_or_counted=True));print('634 cohort verification PASS',positive,'positive contexts',negative,'counterexamples',flush=True)
if __name__=='__main__':main()
