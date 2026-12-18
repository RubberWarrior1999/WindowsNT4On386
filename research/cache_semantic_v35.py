"""Semantic-contract deduplication above the immutable byte-contract cache."""
from cache_cas_v35 import *
from proof_registers_v35 import pure35
from superopt_v34 import instructions,GPRS,FLAGS,z,core

def fingerprint(old,new):
    a,b=pure35(old),pure35(new)
    def state(s):return dict(regs=[z.simplify(s['regs'][r]).sexpr() for r in GPRS],flags=[(f,z.simplify(s['flags'][f]).sexpr()) for f in FLAGS if f not in s['undefined']],undefined=sorted(s['undefined']))
    contract=dict(old=state(a),new=state(b),mode=32,preconditions='true',exception_scope='pure register operations; no data memory, DIV, LOCK, stack mutation; fetch/layout not certified',
        model=core.sha((ROOT/'superopt_model_v32.py').read_bytes()+(ROOT/'proof_registers_v35.py').read_bytes()+Path(__file__).read_bytes()),z3=z.get_version_string())
    return digest(json.dumps(contract,sort_keys=True).encode()),contract

class SemanticCache:
    def __init__(self):self.base=Lemmas35();self.hits=0;self.misses=0
    def prove(self,old,new):
        try:key,contract=fingerprint(old,new)
        except (ValueError,z.Z3Exception):return self.base.prove(old,new)
        with lock(CACHE/'semantic-locks'/key,timeout=600):
            db=connection();db.execute('CREATE TABLE IF NOT EXISTS semantic_contracts(k TEXT PRIMARY KEY,status TEXT,result TEXT,files TEXT)');row=db.execute('SELECT status,result,files FROM semantic_contracts WHERE k=?',(key,)).fetchone()
            if row and row[0] in ['unsat','sat'] and Store.validate(json.loads(row[2])):
                self.hits+=1;p=json.loads(row[1]);db.close();return dict(p,semantic_cache_hit=True,semantic_contract=key,decoded_byte_binding=dict(old=old.hex(),new=new.hex()),new_solver_queries=0)
            self.misses+=1;p=self.base.prove(old,new);files=list(p.get('immutable_artifacts',[]));contract_file=STORE.publish(json.dumps(contract,sort_keys=True).encode());files.append(dict(contract_file,kind='decoded-full-state-semantic-contract'))
            result=STORE.publish(json.dumps(dict(proof=p,source_pair=[old.hex(),new.hex()]),sort_keys=True).encode());files.append(dict(result,kind='proof-result'))
            db.execute('INSERT OR REPLACE INTO semantic_contracts VALUES(?,?,?,?)',(key,p['status'],json.dumps(p),json.dumps(files)));db.commit();db.close()
            return dict(p,semantic_cache_hit=False,semantic_contract=key,decoded_byte_binding=dict(old=old.hex(),new=new.hex()))
