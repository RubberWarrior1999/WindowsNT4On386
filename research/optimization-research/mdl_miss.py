"""Check ONLY excluded records, keeping participant identity and event order."""
from astra import *
from MDL_owner_key_v58 import owner_key
from mdl_phases import stat
from bisect import bisect_right
guard('pop-miss-supplement')
base=read(D/'mdl-phases.json');a=read(PARENT/'MDL-owner386-r1-analysis.json')
inv=[a['invocations'][k] for family,k,reason,path in base['invalid'] if family=='allocate' and path==[0,1,21,2,3,21,4,9,10,11]]
assert len(inv)==len(base['invalid'])==46
starts=[r['entry_tsc'] for r in inv]
assert starts==sorted(starts) and all(x['return_tsc']<y['entry_tsc']for x,y in zip(inv,inv[1:]))
trace=PARENT/'MDL-owner386-r1/phase-and-init-events.jsonl'
assert sha(trace)==base['trace_sha']
rows=[[] for x in inv]
for line in trace.open():
    x=json.loads(line)
    if x['type']!='event':continue
    i=bisect_right(starts,x['tsc'])-1
    if i<0 or x['tsc']>inv[i]['return_tsc']:continue
    key,why=owner_key(x)
    if key==tuple(inv[i]['identity']):
        assert not x['fault']
        rows[i].append((x['tsc'],x['id'],x['before'][0],x['body']))
res=[]
for ev,src in zip(rows,inv):
    assert [r[1] for r in ev]==[0,1,21,2,3,21,4,9,10,11]
    assert ev[3][2]==0 and ev[6][2]==src['pointer']!=0
    assert [e['tsc']for e in src['providers']]==[ev[j][0]for j in [3,4,6]]
    assert src['entry_tsc']==ev[0][0] and src['return_tsc']==ev[-1][0]
    part={k:ev[hi][0]-ev[lo][0]for k,lo,hi in [('prep',0,1),('first_pop',1,3),('miss_path',3,4),('callback',4,6),('join',6,7),('size',7,8),('initialization',8,9)]}
    span=ev[-1][0]-ev[0][0];assert sum(part.values())==span
    res.append(dict(generation=src['generation_id'],phase=src['phase'],**part,elapsed=span,observed_body=sum(z[-1]for z in ev[:-1])))
stats={k:stat([x[k] for x in res]) for k in res[0] if k not in ('generation','phase')}
emit('mdl-misses.json',dict(time=utcnow(),source=sha(Path(__file__)),prior=sha(D/'mdl-phases.json'),rows=res,stats=stats,nested_pop_is_not_an_additional_allocation=True,no_wait_inference=True))
print({k:(x['median'],x['p95'])for k,x in stats.items()})

