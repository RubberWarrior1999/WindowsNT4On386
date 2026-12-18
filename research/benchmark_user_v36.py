"""Reuse frozen v35 packed PIT protocol, with five seeds and separate evidence."""
import benchmark_catalog_v35 as prior
from superopt_v36 import OUT,ROOT,atomic_json
import inspect,types,sys,os,json,subprocess,concurrent.futures
SEEDS=[0,1,2,0x7fffffff,0xffffffff]

def scope(seed):
    dest=OUT/('pit-seed-'+str(seed));dest.mkdir(exist_ok=True);s=dict(prior.__dict__,OUT=dest,BENCH=dest/'user36-bench')
    for name in ['label','summary','run']:s[name]=types.FunctionType(getattr(prior,name).__code__,s,argdefs=getattr(prior,name).__defaults__)
    code=inspect.getsource(prior.build).replace('    if variable:\n','    if False:\n').replace('mov edi,2;',f'mov edi,{seed};')
    exec(compile(code,'<v36 five-seed packed build>','exec'),s)
    exec(compile(inspect.getsource(prior.analyze).replace('edi=2,',f'edi={seed},'),'<v36 exact expected seed>','exec'),s)
    return s

def build():
    data=json.loads((OUT/'exact-all-catalog.json').read_text())
    for seed in SEEDS:
        s=scope(seed);atomic_json(s['OUT']/'exact-all-catalog.json',data);s['build'](variable=True)

def batch():
    rep=os.environ.get('NT4_PACKED_REPETITION','');jobs=[(seed,c['name']) for seed in SEEDS for c in prior.PROFILES]
    def one(job):
        seed,cpu=job;s=scope(seed)
        # Each seed uses a unique name, which the launch label includes.
        for attempt in range(1,4):
            label=s['label']('shard000',cpu,attempt);result=ROOT/'reports'/label/'result.json'
            if result.exists():
                if json.loads(result.read_text()).get('benchmark_marker')=='0x35b0d00d':return seed,cpu,str(result)
                continue
            env=dict(os.environ);env['NT4_PACKED_ATTEMPT']=str(attempt)
            log=s['OUT']/(cpu+rep+'-attempt'+str(attempt)+'.txt')
            with log.open('wb') as f:p=subprocess.run([sys.executable,__file__,'run',str(seed),cpu],env=env,stdout=f,stderr=subprocess.STDOUT,creationflags=0x08000000)
            if p.returncode==0:return seed,cpu,str(result)
        raise RuntimeError(('No valid invisible capture',job))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:done=list(pool.map(one,jobs))
    for seed in SEEDS:atomic_json(scope(seed)['BENCH']/('runs-index'+rep+'.json'),{'shard000|'+cpu:path for value,cpu,path in done if value==seed})

def analyze():
    rep=os.environ.get('NT4_PACKED_REPETITION','');rows=[]
    for seed in SEEDS:
        s=scope(seed);s['analyze']();d=json.loads((s['OUT']/('pareto-all-timing'+rep+'.json')).read_text());rows.extend(dict(r,EDI_seed=seed) for r in d['results'])
    atomic_json(OUT/('USER32-timing'+rep+'.json'),dict(passed=True,results=rows,samples=len(rows)*8,seed_count=5,CPU_count=5,scope='whole-window PIT/86Box; no Windows or physical-hardware speedup inferred'))

# Keep label uniqueness across seeds without modifying the reference harness.
original_scope=scope
def scope(seed):
    s=original_scope(seed);s['BENCH']=s['OUT']/('user36-s'+str(seed));return s

if __name__=='__main__':
    if sys.argv[1]=='run':scope(int(sys.argv[2]))['run']('shard000',sys.argv[3])
    else:{'build':build,'batch':batch,'analyze':analyze}[sys.argv[1]]()
