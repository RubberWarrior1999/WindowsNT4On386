"""NT4 immutable proof CAS; frozen Server 2003 v26 Store/OS locks unchanged."""
from pathlib import Path
import sys,json,hashlib,sqlite3,os,time,uuid
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v35';METHODS=OUT/'methods'
sys.path.insert(0,str(METHODS))
from content_cache import Store,lock
CACHE=OUT/'cache';STORE=Store(CACHE);DB=CACHE/'contracts.sqlite'

def digest(data):return hashlib.sha256(data).hexdigest()
def atomic_json(path,data):
    path=Path(path)
    with lock(path.with_suffix(path.suffix+'.lock')):
        tmp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
        with tmp.open('xb') as f:f.write((json.dumps(data,indent=2)+'\n').encode());f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)

def connection():
    db=sqlite3.connect(DB,timeout=60);db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA busy_timeout=60000')
    db.execute('CREATE TABLE IF NOT EXISTS contracts(k TEXT PRIMARY KEY,status TEXT,model TEXT,result TEXT,files TEXT)');return db

class Lemmas35:
    def __init__(self):
        from ssa_superopt_v34 import MODEL,SCHEMA
        self.model=MODEL;self.schema=SCHEMA;self.hits=0;self.misses=0;self.imported=0
        self.prior={}
        index=ROOT/'superopt-v34/proof-index.json'
        if index.exists():
            d=json.loads(index.read_text())
            if d['model_digest']==self.model:self.prior={(p['old'],p['new']):p['proof'] for p in d['pairs']}
    def prove(self,old,new):
        from superopt_v34 import prove34,z,instructions
        xchg=any(i.mnemonic=='xchg' for raw in [old,new] for i in instructions(raw))
        model=digest((self.model+digest((ROOT/'proof_registers_v35.py').read_bytes())).encode()) if xchg else self.model
        schema=self.schema+('+register-XCHG-v35' if xchg else '')
        contract=dict(old=old.hex(),new=new.hex(),mode=32,precondition='true',model=model,schema=schema,z3=z.get_version_string())
        key=digest(json.dumps(contract,sort_keys=True).encode())
        with lock(CACHE/'query-locks'/key,timeout=600):
            db=connection();row=db.execute('SELECT status,result,files FROM contracts WHERE k=?',(key,)).fetchone()
            if row and row[0]!='unknown' and Store.validate(json.loads(row[2])):
                self.hits+=1;db.close();return dict(json.loads(row[1]),immutable_cache_hit=True,cache_key=key)
            self.misses+=1;p=self.prior.get((old.hex(),new.hex())) if not xchg else None;imported=bool(p)
            if p:
                for f,h in [('SMT_file','SMT_sha256'),('lemma_file','lemma_sha256')]:
                    if f in p and digest((ROOT/'superopt-v34'/p[f]).read_bytes())!=p[h]:p=None;imported=False;break
            if not p:
                if xchg:
                    from proof_registers_v35 import prove_xchg
                    p=prove_xchg(old,new)
                else:
                    from ssa_superopt_v34 import Lemmas
                    # Reuse only a hash-validated proof of this exact current
                    # NT4 model contract; stale mutable-name entries fail.
                    p=Lemmas().prove(old,new)
            p=dict(p);files=[]
            for f,h in [('SMT_file','SMT_sha256'),('lemma_file','lemma_sha256')]:
                if f in p:
                    artifact=STORE.publish((ROOT/'superopt-v34'/p[f]).read_bytes());assert artifact['sha256']==p[h]
                    p[f]=artifact['path'];files.append(dict(artifact,kind=f))
            p.update(model_digest=model,contract_schema=schema,cache_key=key,immutable_artifacts=files,historical_proof_imported=imported)
            result=STORE.publish(json.dumps(dict(contract=contract,proof=p),sort_keys=True).encode());all_files=files+[dict(result,kind='result')]
            assert Store.validate(all_files)
            db.execute('INSERT OR REPLACE INTO contracts VALUES(?,?,?,?,?)',(key,p['status'],model,json.dumps(p,sort_keys=True),json.dumps(all_files)));db.commit();db.close()
            self.imported+=int(imported);return dict(p,immutable_cache_hit=False)

def snapshot_history():
    """Publish exact historical bytes; index records stale/missing links honestly."""
    existing=OUT/'historical-snapshot.json'
    if existing.exists():return json.loads(existing.read_text())
    root=ROOT/'superopt-v34';files=list((root/'proofs').glob('*.smt2'))
    files += [root/n for n in ['candidates.json','ssa/actual-candidates.json','ssa/hot-candidates.json','ssa/tests.json','ssa/lemmas.sqlite','proof-index.json'] if (root/n).exists()]
    rows=[]
    for p in files:rows.append(dict(original=str(p),**STORE.publish(p.read_bytes())))
    data=dict(files=rows,originals_untouched=True,historical_missing_or_overwritten_queries_not_reconstructed_as_original=True)
    atomic_json(existing,data);return data

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='publish-test':
        for n in range(12):STORE.publish(('concurrent35-'+str(n%4)).encode())
        print('published',flush=True)
    elif len(sys.argv)>1 and sys.argv[1]=='hold-lock':
        with lock(OUT/'concurrency-tests'/'killed-writer.lock'):
            print('locked',flush=True);time.sleep(300)
    elif len(sys.argv)>1 and sys.argv[1]=='crash-publication':
        import content_cache
        content_cache.os.replace=lambda *args:os._exit(71)
        STORE.publish(b'v35-crash-before-publication')
    else:print('Historical immutable objects',len(snapshot_history()['files']),flush=True)
