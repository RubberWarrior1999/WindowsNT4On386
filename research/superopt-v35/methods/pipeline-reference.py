"""Persistent generation -> SMT -> calibrated PIT pipeline. No binary writes."""
from bench_common import *
import os,time,math,sqlite3,statistics,argparse,collections
from concurrent.futures import ProcessPoolExecutor
sys.path[:0]=[str(R/'engine'),str(R/'shared')]
from content_cache import lock
from durable import Queue
from contracts import digest,validate,research_pareto,integration_pareto
from host_resources import Host,Meter,process
from workers import perform

WEIGHTS={'search':1,'smt':1,'benchmark':2}

def targets(counts,caps,total,sample,dynamic):
    if not dynamic:return dict(caps)
    budget=max(1,min(total,int((os.cpu_count() or 1)*(1-min(.9,sample.get('external_busy',0))))))
    result={s:0 for s in caps};demand={s:counts[s]['PENDING']+counts[s]['RUNNING'] for s in caps}
    # External load may reduce capacity to one token. A two-token emulator
    # must still make bounded progress rather than starve forever.
    minimum=min([WEIGHTS[s] for s in caps if caps[s] and demand[s]] or [1])
    budget=max(minimum,budget)
    # Reserve one slot for every occupied stage, then distribute by backlog.
    for s in sorted(caps,key=lambda s:(-counts[s]['RUNNING'],-demand[s],s)):
        if demand[s] and caps[s] and budget>=WEIGHTS[s]:result[s]=1;budget-=WEIGHTS[s]
    while budget:
        eligible=[s for s in caps if result[s]<min(caps[s],demand[s]) and WEIGHTS[s]<=budget]
        if not eligible:break
        s=max(eligible,key=lambda s:math.sqrt(demand[s])/(result[s]+1)/WEIGHTS[s]);result[s]+=1;budget-=WEIGHTS[s]
    return result

def benefit(window,candidate=None):
    e=window.get('evidence',{});score=1.0
    if candidate:score+=max(0,len(bytes.fromhex(window['before']))-candidate['bytes'])*2+max(0,candidate.get('estimated_cycle_saving',0))
    score+=max(0,e.get('estimated_cycle_saving',0))
    if e.get('executions_per_second') is not None:score+=math.log1p(e['executions_per_second'])
    if e.get('space_certificate') and e.get('helper_distance') is not None:score+=16/(1+max(0,e['helper_distance'])/16)
    return score

class Pipeline:
    def __init__(self,root,windows,search_workers=2,smt_workers=8,benchmark_workers=2,global_workers=8,ram_mb=4096,dynamic=True,candidate_limit=16,profile_overrides=None,levels=('fast',),seconds=1800,host_path=None):
        if min(search_workers,smt_workers,benchmark_workers)<1 or global_workers<2 or ram_mb<512:raise ValueError('Positive stage limits, global budget >=2 (PIT runner plus emulator), and >=512MiB required')
        self.root=Path(root).resolve();self.q=Queue(root);self.caps=dict(search=search_workers,smt=smt_workers,benchmark=benchmark_workers)
        self.global_workers=min(global_workers,os.cpu_count() or 1);self.ram=ram_mb;self.dynamic=dynamic;self.levels=levels;self.seconds=seconds
        self.host=Host(host_path or R.parent/'superopt-host-resources-v27.sqlite',self.global_workers,ram_mb)
        self.options=dict(candidate_limit=candidate_limit,profile_overrides=profile_overrides,run=str(self.root),search_seconds=20,worker_ram_mb=max(128,ram_mb//(self.global_workers+1)))
        self.implementation=digest({str(p.relative_to(R)):sha(p) for folder in [R/'engine',R/'shared'] for p in folder.glob('*.py')} | {n:sha(R/n) for n in ['pipeline.py','workers.py','contracts.py','contract_pareto_v47.py']})
        signature=digest([self.implementation,levels,candidate_limit,profile_overrides])
        self.q.db.execute('CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT)')
        previous=self.q.db.execute("SELECT value FROM metadata WHERE key='configuration'").fetchone()
        if previous and previous[0]!=signature:raise ValueError('Changed implementation/search grammar: preserve this queue and start a new version')
        self.q.db.execute("INSERT OR IGNORE INTO metadata VALUES('configuration',?)",(signature,))
        existing=self.q.db.execute('SELECT payload FROM windows').fetchall()
        if existing and {digest(json.loads(r[0])) for r in existing}!={digest(w) for w in windows}:raise ValueError('Changed input contracts: create a separate queue')
        for w in windows:
            validate(w['context']);self.q.db.execute('INSERT OR IGNORE INTO windows(id,payload) VALUES(?,?)',(w['id'],json.dumps(w)))
            if not existing:self.q.add('search',w['id'],dict(self.options,kind='generate',window=w,profile=levels[0],level=0),benefit(w))
        self.q.commit();self.pending={};self.samples=[];self.measurements=[];self.started=time.monotonic();self.meter=Meter();self.last_sample=0
        self.initial_accepted={r['id'] for r in self.q.db.execute('SELECT id,proof FROM candidates') if r['proof'] and json.loads(r['proof']).get('accepted')}
        self.initial_front={ (r['id'],r['CPU']) for r in self.frontiers()[0]['front'] }

    def window(self,ident):return json.loads(self.q.db.execute('SELECT payload FROM windows WHERE id=?',(ident,)).fetchone()[0])

    def accept(self,job,envelope):
        assert envelope['task']==job['id'] and envelope['payload_hash']==digest(json.loads(job['payload']))
        if not envelope['ok']:
            self.q.db.execute("UPDATE jobs SET state='ERROR',finished=?,result=? WHERE id=?",(time.time(),json.dumps(envelope),job['id']));self.q.commit();return
        result=envelope['result'];payload=json.loads(job['payload']);w=self.window(job['window'])
        self.q.db.execute("UPDATE jobs SET state='DONE',finished=?,result=? WHERE id=?",(time.time(),json.dumps(envelope),job['id']))
        if job['stage']=='search' and payload['kind']=='generate':
            prior_proofs={}
            for completed in self.q.db.execute("SELECT result FROM jobs WHERE stage='smt' AND state='DONE'"):
                done=json.loads(completed[0])['result'];sem=done['semantic_id']
                if sem not in prior_proofs or done['proof'].get('accepted'):prior_proofs[sem]=done['proof']
            for c in result['candidates']:
                key=digest(['smt',c['semantic_id'],1500]);proof=prior_proofs.get(c['semantic_id'])
                self.q.db.execute('INSERT OR IGNORE INTO candidates VALUES(?,?,?,?)',(c['id'],w['id'],json.dumps(c),json.dumps(proof) if proof else None))
                self.q.add('smt',w['id'],dict(candidate=c,run=str(self.root),solver_ms=1500,retry=0),benefit(w,c),key)
            self.q.event('generated',dict(window=w['id'],proposals=result['generated'],admitted=len(result['candidates']),states=result['states']))
        elif job['stage']=='smt':
            for r in self.q.db.execute('SELECT id,payload FROM candidates WHERE window=?',(w['id'],)).fetchall():
                c=json.loads(r['payload'])
                if c['semantic_id']==result['semantic_id']:self.q.db.execute('UPDATE candidates SET proof=? WHERE id=?',(json.dumps(result['proof']),r['id']))
            if result['status']=='UNKNOWN' and payload['retry']<1 and benefit(w,payload['candidate'])>1:
                retry=dict(payload,solver_ms=6000,retry=1);self.q.add('smt',w['id'],retry,benefit(w,payload['candidate'])/2,digest(['smt',result['semantic_id'],6000]));self.q.event('selective_unknown_retry',dict(window=w['id'],semantic_id=result['semantic_id'],strategy='compositional SSA; previous UNSAT obligations retained'))
        elif job['stage']=='search':
            for vm in result['runs']:self.q.add('benchmark',w['id'],dict(folder=result['folder'],vm=vm),benefit(w))
        elif job['stage']=='benchmark':self.q.event('measured',dict(window=w['id'],rows=result['rows'],calibration_error=result['calibration_error']))
        self.q.commit()

    def advance_windows(self):
        for r in self.q.db.execute('SELECT * FROM windows').fetchall():
            w=json.loads(r['payload']);jobs=self.q.db.execute('SELECT stage,state,payload FROM jobs WHERE window=?',(w['id'],)).fetchall()
            if r['prepared'] or any(j['stage'] in ['search','smt'] and j['state'] in ['PENDING','RUNNING'] for j in jobs):continue
            if any(j['state']=='ERROR' for j in jobs):continue
            candidates=[]
            for c in self.q.db.execute('SELECT payload,proof FROM candidates WHERE window=?',(w['id'],)):
                if c['proof'] and json.loads(c['proof']).get('accepted'):candidates.append(dict(json.loads(c['payload']),proof=json.loads(c['proof'])))
            if w['context']['functional_contract']['preconditions']!='true':
                self.q.event('benchmark_withheld',dict(window=w['id'],reason='Conditional domain needs certified representative inputs and loop invariance'));self.q.db.execute('UPDATE windows SET prepared=1 WHERE id=?',(w['id'],));continue
            candidates.sort(key=lambda c:(c['bytes'],sum(c['estimated_costs'].values()),c['new']))
            picks=candidates[:1]
            if candidates:
                fastest=min(candidates,key=lambda c:(sum(c['estimated_costs'].values()),c['bytes'],c['new']))
                if fastest not in picks:picks.append(fastest)
                elif len(candidates)>1:picks.append(candidates[1])
            original=dict(id=digest([w['context'],w['before']]),new=w['before'],bytes=len(bytes.fromhex(w['before'])),context=w['context'],proof=dict(accepted=True,reference_identity=True))
            self.q.add('search',w['id'],dict(kind='prepare',run=str(self.root),window=w,candidates=[original]+picks),benefit(w)+10)
            self.q.db.execute('UPDATE windows SET prepared=1 WHERE id=?',(w['id'],))
        self.q.commit()

    def frontiers(self):
        rows=[]
        for wrow in self.q.db.execute('SELECT * FROM windows'):
            w=json.loads(wrow['payload']);candidates={}
            for r in self.q.db.execute("SELECT result FROM jobs WHERE window=? AND stage='search' AND state='DONE'",(w['id'],)):
                result=json.loads(r[0])['result']
                if 'runs' in result:candidates.update({c['id']:c for c in result['candidates']})
            measured=collections.defaultdict(list)
            for r in self.q.db.execute("SELECT result FROM jobs WHERE window=? AND stage='benchmark' AND state='DONE'",(w['id'],)):
                for m in json.loads(r[0])['result']['rows']:measured[m['id'],m['CPU']].append(m)
            complete=self.q.db.execute("SELECT count(*) FROM jobs WHERE window=? AND stage='benchmark' AND state!='DONE'",(w['id'],)).fetchone()[0]==0
            if not complete:continue
            for (ident,cpu),values in measured.items():
                c=candidates[ident];m=dict(values[0],cost_low=min(v['cost_low'] for v in values),cost_high=max(v['cost_high'] for v in values),contract_id=digest(w['context']),contexts=len(values))
                rows.append(dict(c,CPU=cpu,measurement=m))
        return research_pareto(rows),integration_pareto(rows)

    def marginal(self):
        front,_=self.frontiers();points=collections.defaultdict(set)
        for r in front['front']:
            if not r['proof'].get('reference_identity'):points[r['context']['window']].add(r['id']+':'+r['CPU'])
        for wr in self.q.db.execute('SELECT * FROM windows').fetchall():
            w=json.loads(wr['payload'])
            if not wr['prepared'] or self.q.db.execute("SELECT count(*) FROM jobs WHERE window=? AND state IN ('PENDING','RUNNING','ERROR')",(w['id'],)).fetchone()[0]:continue
            generators=[json.loads(r[0]) for r in self.q.db.execute("SELECT payload FROM jobs WHERE window=? AND stage='search'",(w['id'],)) if json.loads(r[0])['kind']=='generate']
            level=max(g['level'] for g in generators);eventkey='marginal:'+w['id']+':'+str(level)
            if self.q.db.execute('SELECT 1 FROM events WHERE kind=?',(eventkey,)).fetchone():continue
            previous=set()
            for row in self.q.db.execute('SELECT payload FROM events WHERE kind LIKE ?',('marginal:'+w['id']+':%',)):
                previous.update(json.loads(row[0]).get('point_ids',[]))
            current=points[w['context']['window']];gain=len(current-previous)
            self.q.event(eventkey,dict(window=w['id'],level=level,measured_points=len(current),new_points=gain,point_ids=sorted(current),reallocated=gain==0))
            if gain>0 and level+1<len(self.levels):
                self.q.add('search',w['id'],dict(self.options,kind='generate',window=w,profile=self.levels[level+1],level=level+1),benefit(w)/(level+2));self.q.db.execute('UPDATE windows SET prepared=0 WHERE id=?',(w['id'],))
        self.q.commit()

    def run(self):
        from host_resources import process
        with lock(self.root/'coordinator.lock',timeout=1),ProcessPoolExecutor(max_workers=self.global_workers) as pool:
            for job in self.q.db.execute("SELECT * FROM jobs WHERE state='RUNNING'").fetchall():
                out=self.root/'outbox'/(job['id']+'.json')
                if out.exists():self.accept(job,json.loads(out.read_text()));self.host.release(job['lease'])
                else:
                    db=self.host.connect();lease=db.execute('SELECT worker,extras FROM leases WHERE id=?',(job['lease'],)).fetchone();db.close()
                    if lease and any(process(pid)['alive'] for pid in [lease[0]]+json.loads(lease[1]) if pid):raise RuntimeError('Previous task workers still running; resume after they finish')
                    self.host.release(job['lease']);self.q.db.execute("UPDATE jobs SET state='PENDING',lease=NULL WHERE id=?",(job['id'],))
            self.q.commit()
            sample=dict(external_busy=0,rss=0,available=self.ram*2**20);limits=self.caps
            while time.monotonic()-self.started<self.seconds:
                for future,(job,lease) in list(self.pending.items()):
                    if future.done():
                        try:value=future.result()
                        except Exception as e:value=dict(ok=False,task=job['id'],payload_hash=digest(json.loads(job['payload'])),error=str(e),seconds=0,cpu_seconds=0)
                        self.accept(job,value);self.host.release(lease);del self.pending[future]
                self.advance_windows();self.marginal();counts=self.q.counts()
                if not any(v['PENDING']+v['RUNNING'] for v in counts.values()):
                    self.marginal();counts=self.q.counts()
                    if not any(v['PENDING']+v['RUNNING'] for v in counts.values()):break
                if time.monotonic()-self.last_sample>=.5:
                    pids={os.getpid()}|{p.pid for p in pool._processes.values()}|self.host.pids();sample=self.meter.sample(pids);self.samples.append(sample)
                    limits=targets(counts,self.caps,self.global_workers,sample,self.dynamic);self.q.event('resources',dict(sample=sample,queues=counts,targets=limits));self.q.commit();self.last_sample=time.monotonic()
                submitted=False
                if sample['rss']<self.ram*2**20:
                    for stage in sorted(self.caps,key=lambda s:counts[s]['PENDING']/(1+counts[s]['RUNNING']),reverse=True):
                        if counts[stage]['RUNNING']>=limits[stage]:continue
                        job=self.q.ready(stage)
                        if job is None:continue
                        lease=self.host.acquire(WEIGHTS[stage],384 if stage=='benchmark' else 256)
                        if not lease:continue
                        self.q.claim(job['id'],lease);task=dict(job);task['payload']=json.loads(task['payload']);future=pool.submit(perform,task,self.host.path,lease,str(self.root));self.pending[future]=(dict(job),lease);submitted=True
                if not submitted:time.sleep(.025)
            # Bounded in-flight SMT/ROM jobs finish and publish durable results.
            for future,(job,lease) in list(self.pending.items()):self.accept(job,future.result());self.host.release(lease)
            self.pending.clear()
        return self.report()

    def report(self):
        elapsed=time.monotonic()-self.started;front,integration=self.frontiers();accepted=[]
        for r in self.q.db.execute('SELECT payload,proof FROM candidates'):
            if r['proof'] and json.loads(r['proof']).get('accepted'):accepted.append(json.loads(r['payload']))
        tasks=[dict(r) for r in self.q.db.execute('SELECT * FROM jobs')];waits={s:[r['started']-r['created'] for r in tasks if r['stage']==s and r['started'] is not None] for s in self.caps}
        points=[r for r in front['front'] if not r['proof'].get('reference_identity')]
        new_accepted=[c for c in accepted if c['id'] not in self.initial_accepted]
        new_points=[r for r in points if (r['id'],r['CPU']) not in self.initial_front]
        proof_results=[json.loads(t['result'])['result'] for t in tasks if t['stage']=='smt' and t['state']=='DONE']
        out=dict(status='COMPLETE' if all(r['state']=='DONE' for r in tasks) else 'INCOMPLETE',seconds=elapsed,caps=self.caps,global_limit=self.global_workers,dynamic=self.dynamic,implementation_sha256=self.implementation,
            distinct_smt_jobs=len(proof_results),smt_queries_executed=sum(r['proof'].get('SMT_queries_executed',0) for r in proof_results),
            smt_statuses=dict(collections.Counter(r['status'] for r in proof_results)),
            proved_alternatives=len(accepted),new_proofs_this_invocation=len(new_accepted),proved_per_minute=len(new_accepted)*60/elapsed,measured_pareto_points=len(points),new_points_this_invocation=len(new_points),pareto_points_per_hour=len(new_points)*3600/elapsed,
            queue_wait_seconds={s:dict(mean=statistics.mean(q) if q else 0,max=max(q,default=0),count=len(q)) for s,q in waits.items()},
            peak_sampled_ram=max([0]+[s['rss'] for s in self.samples]),mean_pipeline_cpu=statistics.mean([s['pipeline_cpu'] for s in self.samples]) if self.samples else 0,
            mean_system_cpu=statistics.mean([s['system_busy'] for s in self.samples]) if self.samples else 0,samples=self.samples,
            research_frontier=front,integration_frontier=integration,candidate_set=sorted(c['id'] for c in accepted),jobs_by_stage=self.q.counts(),
            unmeasured_proved_candidates=sorted(set(c['id'] for c in accepted)-set(r['id'] for r in front['front']+front['dominated'])),
            source_scope='Complete generation/SMT/new private PIT measurement workload; not a Windows runtime or stability test; novelty counted within this invocation, not historically',integration_authorized=False)
        save(self.root/'summary.json',out);self.q.close();self.host.close();return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--input',type=Path,required=True);ap.add_argument('--run',type=Path,required=True)
    for name,default in [('search-workers',2),('smt-workers',8),('benchmark-workers',2),('global-workers',8),('ram-mb',4096),('candidate-limit',16),('seconds',1800)]:ap.add_argument('--'+name,type=int,default=default)
    ap.add_argument('--static',action='store_true');ap.add_argument('--levels',default='fast');ap.add_argument('--profile-config',type=Path)
    args=ap.parse_args();kwargs=vars(args);input=kwargs.pop('input');run=kwargs.pop('run');kwargs['dynamic']=not kwargs.pop('static');kwargs['levels']=tuple(kwargs['levels'].split(','));config=kwargs.pop('profile_config');kwargs['profile_overrides']=json.loads(config.read_text()) if config else None
    result=Pipeline(run,json.loads(input.read_text())['windows'],**kwargs).run();print(json.dumps({k:result[k] for k in ['status','seconds','proved_alternatives','measured_pareto_points','peak_sampled_ram']}),flush=True)
if __name__=='__main__':main()
