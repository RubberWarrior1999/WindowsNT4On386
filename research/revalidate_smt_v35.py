"""Immutable historical snapshot, all catalog links, fresh authoritative DAG."""
from cache_cas_v35 import *
from superopt_v34 import z,core,GPRS,FLAGS
from test_superopt_v33 import run
import random

def collect():
    files=['candidates.json','ssa/actual-candidates.json','ssa/hot-candidates.json','ssa/tests.json','polytext-placement/placement.json']
    refs=[];pairs={}
    def walk(x,old=None,new=None,where=''):
        if isinstance(x,list):
            for n,v in enumerate(x):walk(v,old,new,where+'/'+str(n))
        elif isinstance(x,dict):
            old=x.get('old',old);new=x.get('new',new)
            if 'pure_window' in x:new=x['pure_window']
            if 'SMT_file' in x:
                assert old and new,where
                refs.append(dict(where=where,old=old,new=new,historical_proof=x));pairs[old,new]=x
            for k,v in x.items():
                if k not in ['SMT_file','lemma_file']:walk(v,old,new,where+'/'+k)
    root=ROOT/'superopt-v34'
    for f in files:
        data=json.loads((root/f).read_text());old='8bc76bc0288bd603c63bf0' if f.startswith('polytext') else None
        walk(data,old,None,f)
    return refs,pairs

def main():
    snapshot=snapshot_history();refs,pairs=collect();cache=Lemmas35();links=[];authoritative=[];proof_files={};rng=random.Random(0x350067);contexts=0
    for ref in refs:
        p=ref['historical_proof'];checked=[]
        for f,h in [('SMT_file','SMT_sha256'),('lemma_file','lemma_sha256')]:
            if f not in p:continue
            path=ROOT/'superopt-v34'/p[f];actual=digest(path.read_bytes()) if path.exists() else None
            checked.append(dict(field=f,path=str(path),recorded_hash=p[h],actual_hash=actual,historical_hash_matches=actual==p[h]))
        links.append(dict(where=ref['where'],old=ref['old'],new=ref['new'],historical_links=checked,original_record_preserved=True))
    for n,((old,new),legacy) in enumerate(pairs.items()):
        if n%20==0:print('CAS revalidate',n,'/',len(pairs),flush=True)
        p=cache.prove(bytes.fromhex(old),bytes.fromhex(new));assert p['proved'] and p['status']=='unsat',(old,new,p)
        for a in p['immutable_artifacts']:proof_files[a['sha256']]=a
        # Full decoded execution on independent Unicorn with edge/random inputs.
        for k in range(4):
            values={r:rng.getrandbits(32) for r in GPRS};values['edi']=[0,1,0x80000000,0xffffffff][k];flags=2|(rng.getrandbits(12)&0xcd5)
            assert run(bytes.fromhex(old),values,flags)==run(bytes.fromhex(new),values,flags);contexts+=1
        authoritative.append(dict(old=old,new=new,proof=p))
    replay=[]
    for n,a in enumerate(proof_files.values()):
        q=z.Solver();q.set(timeout=5000);q.from_string(Path(a['path']).read_text());status=str(q.check());assert status=='unsat',(a,status)
        replay.append(dict(**a,replayed=status))
    atomic_json(OUT/'catalog-revalidated.json',dict(passed=True,historical_references=links,pairs=authoritative,SMT_replayed=replay,reference_count=len(refs),unique_pairs=len(pairs),
        historical_link_mismatches=sum(not f['historical_hash_matches'] for r in links for f in r['historical_links']),independent_contexts=contexts,all_current_DAGs_UNSAT=True,
        historical_snapshot_objects=len(snapshot['files']),historical_catalogs_not_modified=True,unrecoverable_previous_query_bytes_not_fabricated=True,cache_hits=cache.hits,cache_misses=cache.misses))
    print('Immutable catalog revalidation PASS',len(refs),'references',len(pairs),'pairs',len(replay),'SMT artifacts',contexts,'contexts',flush=True)
if __name__=='__main__':main()
