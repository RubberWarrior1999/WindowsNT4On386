"""Durable NT4 search/SMT stages using Server's dynamic token allocation policy."""
from cache_cas_v35 import *
from concurrent.futures import ProcessPoolExecutor,wait,FIRST_COMPLETED
import ast,math

tree=ast.parse((METHODS/'pipeline-reference.py').read_text());allocation=ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='targets'],type_ignores=[])
scope=dict(os=os,math=math,WEIGHTS={'search':1,'smt':1,'benchmark':2});exec(compile(allocation,'<frozen Server heterogeneous token allocator>','exec'),scope);targets=scope['targets']

def worker(kind,payload):
    start=time.monotonic()
    if kind=='search':
        from exact_catalog_v35 import proposals
        result=proposals(payload)
    else:
        from cache_semantic_v35 import SemanticCache
        cache=SemanticCache();p=cache.prove(bytes.fromhex(payload['old']),bytes.fromhex(payload['new']));result=dict(**payload,proof=p)
    return dict(result=result,seconds=time.monotonic()-start,pid=os.getpid())

def main():
    from exact_catalog_v35 import inventory
    import psutil
    tag=os.environ.get('NT4_HET_EXACT_TAG','');assert all(c.isalnum() or c in '-_' for c in tag)
    root=OUT/('heterogeneous-exact'+tag);root.mkdir(exist_ok=True);db=sqlite3.connect(root/'queue.sqlite');db.row_factory=sqlite3.Row
    db.executescript('PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,kind TEXT,state TEXT,payload TEXT,result TEXT);CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);')
    windows=inventory();signature=digest((Path(__file__).read_bytes()+(ROOT/'exact_catalog_v35.py').read_bytes()+json.dumps(windows,sort_keys=True).encode()))
    prior=db.execute("SELECT v FROM meta WHERE k='signature'").fetchone();assert not prior or prior[0]==signature,'Changed grammar: preserve this queue and choose a new revision'
    db.execute("INSERT OR IGNORE INTO meta VALUES('signature',?)",(signature,))
    for w in windows:db.execute('INSERT OR IGNORE INTO jobs VALUES(?,?,?,?,NULL)',(w['id'],'search','PENDING',json.dumps(w)))
    db.commit();events=[];pending={};began=time.monotonic()
    with lock(root/'coordinator.lock',timeout=1),ProcessPoolExecutor(max_workers=3) as pool:
        # A duplicate retry remains safe even if a previous orphan worker is
        # completing: semantic/query/object OS locks serialize publication.
        db.execute("UPDATE jobs SET state='PENDING' WHERE state='RUNNING'");db.commit()
        while True:
            counts={k:{'PENDING':0,'RUNNING':0} for k in ['search','smt','benchmark']}
            for r in db.execute('SELECT kind,state,count(*) n FROM jobs GROUP BY kind,state'):
                if r['state'] in counts[r['kind']]:counts[r['kind']][r['state']]=r['n']
            if not pending and not any(x['PENDING'] for x in counts.values()):break
            limits=targets(counts,dict(search=1,smt=2,benchmark=1),3,dict(external_busy=0),True)
            available=psutil.virtual_memory().available
            for kind in ['smt','search']:
                if len(pending)>=3 or counts[kind]['RUNNING']>=limits[kind] or available<512*2**20:continue
                job=db.execute("SELECT * FROM jobs WHERE kind=? AND state='PENDING' ORDER BY rowid LIMIT 1",(kind,)).fetchone()
                if job:
                    future=pool.submit(worker,kind,json.loads(job['payload']));pending[future]=dict(job);db.execute("UPDATE jobs SET state='RUNNING' WHERE id=?",(job['id'],));db.commit()
            if not pending:raise RuntimeError('Insufficient memory for bounded workers; queue retained')
            finished,_=wait(pending,timeout=.2,return_when=FIRST_COMPLETED)
            for future in finished:
                job=pending.pop(future);answer=future.result();result=answer['result'];artifact=STORE.publish(json.dumps(answer,sort_keys=True).encode());db.execute("UPDATE jobs SET state='DONE',result=? WHERE id=?",(json.dumps(artifact),job['id']))
                if job['kind']=='search':
                    w=result['window']
                    for code in result['candidates']:
                        payload=dict(window=w['id'],module=w['module'],rva=w['rva'],source_sha256=w['source_sha256'],old=w['old'],new=code,frequency=w['frequency']);ident=digest(json.dumps(payload,sort_keys=True).encode())
                        db.execute('INSERT OR IGNORE INTO jobs VALUES(?,?,?,?,NULL)',(ident,'smt','PENDING',json.dumps(payload)))
                db.commit();events.append(dict(kind=job['kind'],seconds=answer['seconds'],pid=answer['pid'],limits=limits,queues=counts))
                if len(events)%100==0:print('Heterogeneous exact jobs',len(events),flush=True)
    rows=[]
    for r in db.execute("SELECT result FROM jobs WHERE kind='smt' AND state='DONE'"):
        a=json.loads(r['result']);assert Store.validate([a]);rows.append(json.loads(Path(a['path']).read_text())['result'])
    atomic_json(OUT/'exact-all-catalog.json',dict(passed=True,windows=windows,rows=rows,accepted=sum(r['proof']['proved'] for r in rows),rejected=sum(not r['proof']['proved'] for r in rows),
        immutable_outbox=True,stages=dict(search_workers=1,SMT_workers=2,global_workers=3),Server_allocator_source_sha256=digest((METHODS/'pipeline-reference.py').read_bytes()),events=events,seconds=time.monotonic()-began,
        all_exact_size=True,OS_integrations=0,no_executed_NOP=True,semantic_hits=sum(r['proof'].get('semantic_cache_hit',False) for r in rows)))
    print('All-catalog exact encoding pass complete',len(windows),'windows',len(rows),'proof-bound proposals',flush=True)
if __name__=='__main__':main()
