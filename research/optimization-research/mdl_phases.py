"""Partition observed half-open boundaries. Never dereference a retired object."""
from astra import *
from MDL_owner_key_v58 import owner_key
from statistics import median
from collections import Counter,defaultdict
from bisect import bisect_left,bisect_right
from math import ceil
def stat(v):
    return dict(n=len(v),median=median(v),p95=sorted(v)[ceil(.95*len(v))-1],maximum=max(v),sum=sum(v))
def main():
    guard('MDL decomposition',130)
    p=PARENT/'MDL-owner386-r1-analysis.json';m=read(p)
    prior=read(PARENT/'MDL-owner/unjoined128-free-entry-censor-analysis.json')
    f=PARENT/'MDL-owner386-r1/phase-and-init-events.jsonl'
    assert sha(f)==m['trace_sha256']==prior['trace_sha256'] and sha(p)==prior['source_analysis_sha256']
    assert all(m['checks'].values()) and not m['event_cap_reached_or_ambiguous']
    times=[];events=[]
    with f.open()as inp:
        for ln in inp:
            x=json.loads(ln)
            if x.get('type')!='event':continue
            key,reason=owner_key(x)
            times.append(x['tsc']);events.append((x['tsc'],x['id'],key,x['body'],x['delta'],x['fault']))
    assert len(times)==76335 and times==sorted(times)
    invalid=[];rows=[]
    for mode,cases in [('allocate',m['invocations']),('free',m['free_completed_frames'])]:
        for j,rec in enumerate(cases):
            a,b=rec['entry_tsc'],rec['return_tsc'];key=tuple(rec['identity'])
            span=events[bisect_left(times,a):bisect_right(times,b)]
            own=[x for x in span if x[2]==key]
            foreign=sum(x[2] is not None and x[2]!=key for x in span)
            missing=sum(x[2] is None for x in span)
            ids=[x[1] for x in own]
            valid=own and own[0][0]==a and own[-1][0]==b and len(ids)==len(set(ids)) and not any(x[-1]for x in own)
            if not valid:
                invalid.append([mode,j,'event alignment or nesting',ids]);continue
            at={z[1]:z[0] for z in own}
            if mode=='allocate':
                if 1 in at:
                    way='pop_miss' if 3 in at else 'pop_hit'
                    marks=[(0,'prepare'),(1,'pop'),(2,'after_pop')]
                    if 3 in at:marks.extend([(3,'callback'),(4,'join')])
                elif 5 in at:
                    way='pool';marks=[(0,'prepare'),(5,'pool'),(6,'join')]
                else:invalid.append([mode,j,'unsupported',ids]);continue
                marks.extend([(9,'size_calculation'),(10,'init_and_publish'),(11,None)])
            else:
                choice=[k for k in [14,16,18] if k in at]
                if len(choice)!=1:invalid.append([mode,j,'unsupported',ids]);continue
                t=choice[0];way={14:'callback',16:'push',18:'pool'}[t]
                marks=[(12,'entry_and_optional_unmap'),(13,'classify'),(t,way),(19,'epilogue'),(20,None)]
            if not all(k in at for k,_ in marks):
                invalid.append([mode,j,'missing breakpoint',ids]);continue
            phases={name:at[k2]-at[k] for (k,name),(k2,_) in zip(marks,marks[1:])}
            assert sum(phases.values())==b-a and min(phases.values())>=0
            # Debit is for instrumented opcode bodies ONLY, not the elapsed subinterval.
            debit=sum(z[3] for z in own if z[0]<b)
            assert 0<=debit<=b-a
            rows.append(dict(mode=mode,index=j,phase=rec['phase'],generation=rec['generation_id'],route=way,entry=a,end=b,inclusive_to_ret=b-a,observed_owner_body=debit,unattributed=b-a-debit,other_identity_samples=foreign,unqualified_samples=missing,segments=phases))
    stats=[]
    for mode,way in sorted(set((r['mode'],r['route']) for r in rows)):
        for phase in ['all','scoped',0,46,47,48,49]:
            sub=[r for r in rows if (r['mode'],r['route'])==(mode,way) and (phase=='all'or phase=='scoped' and r['phase']>0 or phase==r['phase'])]
            if not sub:continue
            stats.append(dict(mode=mode,route=way,phase=phase,n=len(sub),elapsed=stat([r['inclusive_to_ret']for r in sub]),observable_body=stat([r['observed_owner_body']for r in sub]),unattributed=stat([r['unattributed']for r in sub]),steps={k:stat([r['segments'][k]for r in sub]) for k in sub[0]['segments']},other_events=sum(r['other_identity_samples'] for r in sub),unknown_events=sum(r['unqualified_samples']for r in sub)))
    assert len(rows)+len(invalid)==1162
    emit('mdl-phases.json',dict(time=utcnow(),trace_sha=sha(f),analysis_sha=sha(p),source=sha(Path(__file__)),targets=sha(PARENT/'MDL-owner/targets.txt'),phase_jobs=[(t['phase'],t['drive'],t['size']) for t in m['jobs']],stats=stats,rows=rows,invalid=invalid,unjoined_unchanged=prior['open_qualified_generations'],generation_evidence=Counter(z['reuse_class'] for z in m['generations']),caveat='Guest model ticks between observed entry and RET start, excludes RET. Nested windows are not cumulative CPU costs. Scope 0 mixed, 46–49 may include background. No scheduler attribution, no inference of free from pointer alone. Last free event may be a provider join.'))
    for x in stats:
        if x['phase']=='all':print(x['mode'],x['route'],x['n'],x['elapsed']['median'],x['elapsed']['p95'],{k:z['median'] for k,z in x['steps'].items()},x['observable_body']['median'])
    print('excluded',len(invalid),invalid[:2])
if __name__=='__main__':main()
