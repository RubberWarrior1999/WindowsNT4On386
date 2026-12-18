"""Proof-contract CAS cache. UNKNOWN may retry; verified UNSAT is permanent."""
import hashlib,json,sqlite3,time,os,inspect
from pathlib import Path
from content_cache import Store,lock

def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def status(result):
    if result.get('accepted'):return 'PROVED'
    answers=[result.get(k,{}).get('result') for k in ['registers','defined_flags','all_modeled_flags']]
    if 'sat' in answers:return 'SAT'
    if 'unknown' in answers or 'UNKNOWN' in result.get('reason',''):return 'UNKNOWN'
    return 'UNSUPPORTED'

def atomic(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with lock(path.with_name(path.name+'.lock')):
        tmp=path.with_name(path.name+'.'+str(os.getpid())+'.tmp');tmp.write_text(data,encoding='utf-8')
        for attempt in range(40):
            try:os.replace(tmp,path);return
            except PermissionError:
                if attempt==39:raise
                time.sleep(.025)

def refined(engine,old,new,mode,precondition,base,prior_parts):
    """Independent full-entry obligations with SSA simplification; no guessed liveness."""
    Z=engine.Z;x,y,_,pre=engine.contract_fingerprint(old,new,mode,precondition)
    categories={'registers':[(r,x.reg[r]!=y.reg[r]) for r in engine.REGS],
                'defined_flags':[(f,x.flags[f]!=y.flags[f] if f in y.defined else Z.BoolVal(True)) for f in sorted(x.defined)],
                'all_modeled_flags':[(f,x.flags[f]!=y.flags[f]) for f in engine.FLAGS]}
    parts=dict(prior_parts);queries=[];solved=0;reused=0;lemmas=[];dependencies=[]
    timeout=engine.BUDGET['solver_ms'];end=time.monotonic()+timeout/1000*3
    for category,values in categories.items():
        if base.get(category,{}).get('result')=='unsat':
            reused+=1;lemmas.extend(Z.Not(expr) for _,expr in values);dependencies.append('prior-category:'+category);continue
        answers=[]
        for name,expr in values:
            key=category+':'+name
            if parts.get(key,{}).get('result')=='unsat':
                answers.append(parts[key]);reused+=1;lemmas.append(Z.Not(expr));dependencies.append(key);continue
            if time.monotonic()>=end:answers.append(dict(result='unknown',unknown_reason='refinement_budget'));continue
            solver=Z.Then('simplify','propagate-values','solve-eqs','smt').solver()
            solver.set(timeout=max(1,min(timeout,int((end-time.monotonic())*1000))))
            solver.add(pre,*lemmas,Z.simplify(expr));answer=str(solver.check());solved+=1
            q=dict(result=answer,counterexample={str(d):str(solver.model()[d]) for d in solver.model().decls()} if answer=='sat' else None,
                   unknown_reason=solver.reason_unknown() if answer=='unknown' else None,depends_on=list(dependencies))
            parts[key]=q;answers.append(q);queries.append((key,solver.to_smt2()))
            if answer=='unsat':lemmas.append(Z.Not(expr));dependencies.append(key)
        answer='sat' if any(q['result']=='sat' for q in answers) else 'unknown' if any(q['result']=='unknown' for q in answers) else 'unsat'
        base[category]=dict(result=answer,compositional=True,obligations=answers,counterexample=next((q.get('counterexample') for q in answers if q['result']=='sat'),None))
    base['accepted']=all(base[k]['result']=='unsat' for k in categories)
    base['defined_endpoint']=base['registers']['result']==base['defined_flags']['result']=='unsat'
    base.update(refinement='SSA simplification and independent full-entry endpoint obligations',component_proofs=parts,component_unsat_reused=reused,component_queries=solved,
                reason='LOCAL_FULL_STATE_PROVEN' if base['accepted'] else 'COUNTEREXAMPLE_OR_UNKNOWN')
    return base,queries

def checked(engine,old,new,mode,precondition=None):
    root=Path(os.environ.get('SUPEROPT_CACHE_DIR',engine.R/'persistent-cache'));root.mkdir(parents=True,exist_ok=True);store=Store(root/'cas')
    model=hashlib.sha256((inspect.getsource(engine.ChainMachine)+inspect.getsource(engine.execute_chain)+(Path(engine.__file__).parent/'port_base.py').read_text()).encode()).hexdigest()
    timeout=engine.BUDGET['solver_ms']
    bytekey=hashlib.sha256(json.dumps([old.hex(),new.hex(),mode,model,engine.SEMANTICS_VERSION,'true' if precondition is None else precondition.sexpr()]).encode()).hexdigest()
    probe=sqlite3.connect(root/'proofs.sqlite',timeout=60);probe.execute('PRAGMA journal_mode=WAL')
    probe.execute('CREATE TABLE IF NOT EXISTS proofs(k TEXT PRIMARY KEY,ms INTEGER,status TEXT,result TEXT,files TEXT)')
    probe.execute('CREATE TABLE IF NOT EXISTS byte_contracts(k TEXT PRIMARY KEY,semantic_key TEXT)')
    exact=probe.execute('SELECT p.ms,p.status,p.result,p.files FROM byte_contracts b JOIN proofs p ON p.k=b.semantic_key WHERE b.k=?',(bytekey,)).fetchone();probe.close()
    if exact and (exact[1]!='UNKNOWN' or exact[0]>=timeout) and Store.validate(json.loads(exact[3])):
        return dict(json.loads(exact[2]),persistent_cache_hit=True,SMT_queries_executed=0,SMT_queries_resolved=0,symbolic_execution_reused=True)
    fingerprint=engine.contract_fingerprint(old,new,mode,precondition)[2]
    key=hashlib.sha256((fingerprint+model).encode()).hexdigest()
    with lock(root/'query-locks'/key,timeout=max(300,timeout/1000*8)):
        db=sqlite3.connect(root/'proofs.sqlite',timeout=60);db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE IF NOT EXISTS proofs(k TEXT PRIMARY KEY,ms INTEGER,status TEXT,result TEXT,files TEXT)')
        row=db.execute('SELECT ms,status,result,files FROM proofs WHERE k=?',(key,)).fetchone()
        if not row:
            row=db.execute("SELECT ms,status,result,files FROM proofs WHERE status IN ('PROVED','SAT') AND json_extract(result,'$.proof')=? LIMIT 1",(fingerprint,)).fetchone()
        valid=row is not None and Store.validate(json.loads(row[3]))
        if valid and (row[1]!='UNKNOWN' or row[0]>=timeout):
            result=json.loads(row[2])
            db.execute('INSERT OR REPLACE INTO proofs VALUES(?,?,?,?,?)',(key,row[0],row[1],row[2],row[3]))
            db.execute('INSERT OR REPLACE INTO byte_contracts VALUES(?,?)',(bytekey,key));db.commit();db.close()
            return dict(result,persistent_cache_hit=True,SMT_queries_executed=0,SMT_queries_resolved=0)
        prior=json.loads(row[2]) if valid else {};files=json.loads(row[3]) if valid else []
        engine.PROOF_CACHE.pop(fingerprint,None)
        saved_out=engine.OUT;worker=saved_out/'workers'/str(os.getpid());(worker/'proofs').mkdir(parents=True,exist_ok=True);engine.OUT=worker
        try:
            if prior and prior.get('precondition_result')=='sat':
                result,queries=refined(engine,old,new,mode,precondition,prior,prior.get('component_proofs',{}));executed=result['component_queries']
                resolved=sum(result['component_proofs'][k]['result'] in ['sat','unsat'] for k,_ in queries)
                for category,query in queries:files.append(dict(store.publish(query.encode()),kind=category))
            else:
                result=engine._uncached_check(old,new,mode,precondition);executed=4 if result.get('precondition_result')=='sat' else 1
                resolved=int(result.get('precondition_result') in ['sat','unsat'])+sum(result.get(k,{}).get('result') in ['sat','unsat'] for k in ['registers','defined_flags','all_modeled_flags'])
                for p in (worker/'proofs').glob(fingerprint+'-*.smt2'):files.append(dict(store.publish(p.read_bytes()),kind=p.stem.removeprefix(fingerprint+'-')))
                if status(result)=='UNKNOWN' and timeout>=5000:
                    result,queries=refined(engine,old,new,mode,precondition,result,{})
                    executed+=result['component_queries']
                    resolved+=sum(result['component_proofs'][k]['result'] in ['sat','unsat'] for k,_ in queries)
                    for category,query in queries:files.append(dict(store.publish(query.encode()),kind=category))
        finally:engine.OUT=saved_out
        files=list({f['sha256']:f for f in files}.values());result['CAS_artifacts']=files
        result['SMT_queries_executed']=executed
        result['SMT_queries_resolved']=resolved
        files.append(dict(store.publish(json.dumps(result,sort_keys=True).encode()),kind='result'))
        db.execute('INSERT OR REPLACE INTO proofs VALUES(?,?,?,?,?)',(key,timeout,status(result),json.dumps(result),json.dumps(files)))
        db.execute('INSERT OR REPLACE INTO byte_contracts VALUES(?,?)',(bytekey,key));db.commit();db.close()
        return dict(result,persistent_cache_hit=False)
