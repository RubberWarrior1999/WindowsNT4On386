"""Fail-closed analysis of the predeclared active-route cohort, without VM writes."""
from v55_common import *
from collections import defaultdict,Counter
from functools import lru_cache
import statistics

MASK=0xffffffff

def quantile(values,p):
    a=sorted(values);assert a
    x=(len(a)-1)*p;i=int(x);return a[i]+(a[min(i+1,len(a)-1)]-a[i])*(x-i)

def describe(a):
    m=statistics.median(a)
    return dict(count=len(a),median=m,MAD=statistics.median(abs(v-m) for v in a),
        IQR=quantile(a,.75)-quantile(a,.25),min=min(a),max=max(a),p95=quantile(a,.95),all_values=a)

def sequential(op,word):
    t=op['type'];desired=op['desired'];cmp=op['comparand']
    if t==0:return (word+1)&MASK,(word+1)&MASK
    if t==1:return (word-1)&MASK,(word-1)&MASK
    if t==2:return (word+desired)&MASK,word
    if t==3:return desired,word
    assert t==4
    return (desired if word==cmp else word),word

def linearize(ops,final):
    assert len(ops)==16
    indexed={(r['thread'],r['index']):r for r in ops}
    assert len(indexed)==16 and set(indexed)=={(t,i)for t in range(4)for i in range(4)}
    assert all(r['end']>=r['start'] for r in ops)
    dependencies={}
    for key,r in indexed.items():
        dependencies[key]=[(s['thread'],s['index']) for s in ops if s['end']<r['start']]
    @lru_cache(None)
    def visit(progress,word):
        if progress==(4,4,4,4):return () if word==final else None
        for t,i in enumerate(progress):
            if i==4:continue
            key=(t,i);r=indexed[key]
            if any(progress[u]<=v for u,v in dependencies[key]):continue
            new,ret=sequential(r,word)
            if ret!=r['returned']:continue
            nxt=list(progress);nxt[t]+=1;tail=visit(tuple(nxt),new)
            if tail is not None:return (key,)+tail
        return None
    path=visit((0,0,0,0),0)
    return dict(linearizable=path is not None,witness=path,states=visit.cache_info().currsize,
        constraints='Per-thread program order and strict end-before-start; all returns and final DWORD')

def qualify():
    ops=[];word=0
    for i in range(4):
        for t in range(4):
            r=dict(thread=t,index=i,type=(t+i)%5,desired=3+t,comparand=100,start=len(ops)*2,end=len(ops)*2+1)
            word,r['returned']=sequential(r,word);ops.append(r)
    good=linearize(ops,word);assert good['linearizable']
    bad=[dict(r)for r in ops];bad[0]['returned']^=0x40000000
    negative=linearize(bad,word);assert not negative['linearizable']
    # Overlapping timestamps must not invent a real-time dependency on equal endpoints.
    overlap=[dict(r,start=0,end=100)for r in ops];amb=linearize(overlap,word);assert amb['linearizable']
    emit('history-analyzer-qualification.json',dict(passed=True,positive=good,impossible_return=negative,
        overlapping_intervals=amb,algorithm_fixture_not_a_NT4_concurrency_certificate=True))
    print('History analyzer qualified: sequential/overlap witnesses, impossible return rejected',flush=True)

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));revision=2 if name.endswith('-r2')else 1
    protocol_path=OUT/('system-route-predeclared-r2.json'if revision==2 else'system-route-predeclared.json')
    protocol=read(protocol_path)
    assert not LOCK.exists() and not (OUT/'active-vm.lock').exists()
    assert meta['diagnostic_completed'] and not meta['system_candidate_integrated']
    cpu=meta['CPU'];assert cpu['status']=='OBSERVED' and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    journal=folder/('V55SY2.BIN'if revision==2 else'V55SYS.BIN')
    raw=journal.read_bytes();assert len(raw)==65536 and sha(journal)==meta['journal_sha256']
    j=struct.unpack('<16384I',raw);assert j[:4]==(0x55aada7a,365 if revision==2 else 357,0,0x55aad00d)
    assert j[9:11]==(1193182,0) and j[11]%4==0
    rows=[list(j[64+i*32:96+i*32])for i in range(j[1])];counts=Counter(r[0]for r in rows)
    expected={1:2,2:2,30:128,31:8,32:32,39:1,40:192}if revision==2 else{1:8,2:8,10:8,11:1,12:1,14:1,15:1,30:128,31:8,39:1,40:192}
    assert counts==expected,counts
    assert [(r[0],r[1])for r in rows if r[0]in[1,2]]==[(k,p)for p in(range(7,9)if revision==2 else range(1,9))for k in[1,2]]
    if revision==1:assert {r[2]for r in rows if r[0]==10}==set(range(8))
    for r in rows:
        if r[0]==10:assert r[1]==2 and r[3] and r[4] and r[5:9]==[0,0,1,0x55aa0001]
        if r[0]==11:assert r[1]==3 and r[2]==512
        if r[0]==12:assert r[1]==4 and r[2] and r[3]==0
        if r[0]==14:
            h=2166136261
            for b in range(64):
                for k in range(4096):h=((h^((b*17+k*13+7)&255))*16777619)&MASK
            assert r[1]==5 and r[2:5]==[262144,0,h]
        if r[0]==15:assert r[1]==6 and r[2] and r[3] and r[2]!=r[3] and r[4]==0
        if r[0]==39:assert r[1]==8 and r[2:5]==[1,128,2] and r[5]==j[12]
        if r[0]==32:assert r[1]==7 and r[2]<8 and r[3]<4 and r[4:7]==[0,1,0]
    if revision==2:assert {(r[2],r[3])for r in rows if r[0]==32}=={(a,b)for a in range(8)for b in range(4)}
    histories=[]
    for roundno in range(8):
        subset=[r for r in rows if r[0]==30 and r[2]==roundno]
        finals=[r for r in rows if r[0]==31 and r[2]==roundno];assert len(finals)==1
        f=finals[0];assert f[1]==7 and 0<=f[3]<4 and f[5]==j[11]
        ops=[]
        for r in subset:
            assert r[1]==7 and r[13]==1 and r[14] and r[15]==j[11]
            if revision==2:assert r[16:18]==[1,1]
            t,i=r[3:5];typ=(t+i)%5
            desired=(t+1)*3 if typ==2 else 100+t*10+i if typ==3 else 1000+t*10+i
            assert r[5:8]==[typ,desired,100+((t+1)%4)*10+1]
            ops.append(dict(thread=t,index=i,type=typ,desired=r[6],comparand=r[7],
                start=r[8]+(r[9]<<32),end=r[10]+(r[11]<<32),returned=r[12],tid=r[14]))
        assert len({r['tid']for r in ops})==4
        result=linearize(ops,f[4]);assert result['linearizable'],(roundno,result)
        histories.append(dict(round=roundno,final=f[4],operations=ops,analysis=result))
    groups=defaultdict(list);timings=[];seen=set()
    for r in rows:
        if r[0]!=40:continue
        n,order,g,part,arm=r[2:7];key=(n,order,g,part)
        assert key not in seen;seen.add(key)
        assert n in protocol['timing']['lengths'] and order in[0,1] and g<8 and part<4
        assert r[1]==8 and arm==((part^(part>>1))&1)^order
        assert r[9:15]==[n,n*(n-1)//2,1,1,128,2] and r[15:18]==[j[11],j[8],j[8]]
        ticks=r[7]+(r[8]<<32);assert ticks>0 and r[8]<0x80000000
        value=dict(n=n,order=order,group=g,part=part,arm=arm,ticks=ticks,cycles=ticks*40000000/1193182/n)
        timings.append(value);groups[key[:3]].append(value)
    contrasts=[]
    for (n,order,g),values in sorted(groups.items()):
        assert sorted(v['part']for v in values)==[0,1,2,3]
        delta=statistics.mean(v['cycles']for v in values if v['arm']==0)-statistics.mean(v['cycles']for v in values if v['arm']==1)
        contrasts.append(dict(n=n,order=order,group=g,cycles=delta))
    timing=[]
    for n in protocol['timing']['lengths']:
        a=[r['cycles']for r in contrasts if r['n']==n];assert len(a)==16
        p95=quantile([abs(v)for v in a],.95)
        timing.append(dict(n=n,raw_cycles=describe([r['cycles']for r in timings if r['n']==n]),
            identical_CAS_contrasts=describe(a),AA_absolute_p95=p95,
            predeclared_precision_gate_passed=p95<=protocol['timing']['precision_gate_AA_absolute_p95_at_most_cycles']))
    targets=read(OUT/'active-route-targets-r2.json');ids={t['id']:t for t in targets['targets']}
    aggregate=read(folder/'route-aggregates.json');assert aggregate['format']=='NT4-V55-aggregate-1'
    assert aggregate['overflow']==aggregate['negative_body']==0
    frequencies=[];bucketkeys=set()
    for b in aggregate['buckets']:
        key=(b['phase'],b['target'],b['cpl']);assert key not in bucketkeys;bucketkeys.add(key)
        assert b['target']in ids and b['attempts']==b['completed']+b['faults']
        t=ids[b['target']];frequencies.append(dict(**b,module=t['module'],RVA=t['RVA'],labels=t['labels'],
            kind=t['kind'],bytes=t['bytes'],mean_instruction_body_debit=b['body_debit']/b['attempts']if b['attempts']else None))
    events=[json.loads(s)for s in(folder/'phase-and-init-events.jsonl').read_text().splitlines()]
    boots=[e for e in events if e['type']=='event'];binding=read(OUT/'stock-CPU-selection-binding.json');init=[]
    kbase=0x80100000
    for s in binding['selections']:
        for field in['original_NT4_initialization_byte_store','original_NT4_initialization_offset_store']:
            at=s[field];matches=[e for e in boots if e['pc']==kbase+at];assert len(matches)==1,(field,at,len(matches))
            e=matches[0];assert e['fault']==0 and e['sequential']==1 and e['cpl']==0
            assert e['before'][0]==kbase+s['entry']
            expected=kbase+s['selected_target']if field.endswith('byte_store')else(s['selected_target']-s['entry']-5)&MASK
            assert e['before'][1]==expected,(at,e['before'],expected)
            init.append(dict(entry=s['entry'],target=s['selected_target'],store=at,event=e))
    assert len(boots)==8
    emit(name+'-analysis.json',dict(passed_integrity=True,revision=revision,protocol_sha256=sha(protocol_path),
        source_journal_sha256=sha(journal),aggregate_sha256=sha(folder/'route-aggregates.json'),
        events_sha256=sha(folder/'phase-and-init-events.jsonl'),records=j[1],record_kinds=dict(counts),
        CPU=cpu,VirtualLock=dict(succeeded=bool(j[12]),error=j[13]),histories=histories,
        timing_samples=timings,AA_contrasts=contrasts,timing=timing,frequencies=frequencies,
        original_initialization_stores=init,byte_mismatches=sum(b['byte_mismatch']for b in aggregate['buckets']),
        completed_is_no_abort_not_universal_retirement=True,
        phase_counts_include_other_threads_not_exclusive_workload_attribution=True,
        instruction_body_debit_may_include_synchronous_exception_delivery=True,
        whole_function_and_dispatch_cost_not_derived_from_entry_instruction=True,
        observed_zero_hits_not_global_unreachability=True,
        confirmed_candidate_benefit=False,system_candidate_admitted=False,system_candidate_integrated=False))
    print('System-route cohort:',len(histories),'linearizable histories;',len(timings),'A/A samples;',len(frequencies),'PC/phase/CPL buckets',flush=True)
    for t in timing:print('CAS A/A N',t['n'],'median cycles',t['raw_cycles']['median'],'AA95',t['AA_absolute_p95'],'precision',t['predeclared_precision_gate_passed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='qualify':qualify()
    else:main(sys.argv[1])
