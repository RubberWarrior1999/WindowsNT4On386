"""Independently check each ROM result, flags, timing, qualification, contrasts, order and controls."""
from astra import *
from statistics import median,mean
from collections import defaultdict,Counter
import random,math
M=(1<<32)-1
def flags(x,b=1):
    v=(x+b)&M
    sx=x-2**32 if x>=2**31 else x
    sb=b-2**32 if b>=2**31 else b
    return 2|int(x+b>M)|(4 if (v%256).bit_count()%2==0 else 0)|(16 if (x&15)+(b&15)>15 else 0)|(64 if v==0 else 0)|((v>>24)&128)|(2048 if not -2**31<=sx+sb<2**31 else 0)
def quant(v,p):return sorted(v)[math.ceil(p*len(v))-1]
def contrast(cells,n,options,comparisons):
    rng=random.Random(1341)
    groups=sorted(set(k[1] for k in cells if k[0]==n))
    assert groups==list(range(12))
    estimates={};noise={}
    for k in options:
        control=[]
        for g in groups:
            a,b,c,d=cells[(n,g,k)]
            control.append(abs((a+d-b-c)*0.5))
        noise[k]=quant(control,.95)
        estimates[k]=median(mean(cells[(n,g,k)]) for g in groups)
    out=[]
    for a,b in comparisons:
        delta=[mean(cells[(n,g,a)])-mean(cells[(n,g,b)]) for g in groups]
        boot=[median(rng.choices(delta,k=len(delta)))for _ in range(10000)]
        lo=quant(boot,.025);hi=quant(boot,.975);med=median(delta)
        pos=sum(x>0 for x in delta)
        out.append(dict(A=a,B=b,delta_A_minus_B=med,ci95=[lo,hi],p95_control=max(noise[a],noise[b]),positive=pos,strong=med>1 and lo>1 and pos>=11 and max(noise[a],noise[b])<med/2,samples=delta))
    return dict(n=n,fixture_inclusive=estimates,control_abs_p95=noise,comparisons=out)
def input_files(folder):
    pl=read(folder/'plan.json');f=folder/'r1';p=f/'reports/rom/result.json'
    rec=read(f/'closed.json');assert rec['result']==sha(p)
    r=read(p);cpu=r['effective_cpu_model'];fam,hz,mul=pl['profile']
    assert r['marker']=='0x57f1d00d' and r['records_completed']==len(pl['rows'])==len(r['rows'])
    assert cpu['status']=='OBSERVED' and cpu['family']==fam and cpu['hz']==hz and cpu['multiplier']==mul and abs(cpu['bus_hz']*mul-hz)<=1
    assert cpu['two_consecutive_reads_agree'] and cpu['bus_read_directly_from_model'] and cpu['cpu_use_dynarec']==cpu['cpu_debug_regs_486']==0
    assert cpu['exe_sha256']==read(D/'clock486/build.json')['exe']
    head=r['fixture_header']
    assert head[0]==0xa1000000 and (head[1]&~0x60)==0x600007 and (head[2]&~0x60)==0x5007 and head[3]==0xa0000800 and head[4]&0x80000001==0x80000001 and head[5]==0x2000
    tr=f/'boundaries.jsonl'
    trace=[json.loads(v) for v in tr.read_text().splitlines()]
    assert len(trace)==len(r['rows'])*2,len(trace)
    assert sha(folder/'boundaries.txt')==pl['targets'] and sha(folder/'payload.bin')==pl['payload_sha']
    assert sha(f/'vm'/pl['bios'])==pl['rom_sha']
    assert sha(folder/'plan.json')==read(f/'preflight.json')['plan']
    return pl,r,trace,dict(time=utcnow(),checker=sha(Path(__file__)),plan=sha(folder/'plan.json'),result=sha(p),trace=sha(tr),cpu=cpu,reset=r['reset_EDX'])
def analyze(folder):
    guard('check '+folder.name,80)
    pl,r,t,result=input_files(folder)
    cells=defaultdict(list);err=[];names=[x['name']for x in pl['opts']];count=Counter()
    for i,(spec,row) in enumerate(zip(pl['rows'],r['rows'])):
        sid=spec['variant'];n=spec['n'];seed=spec['seed'];cfg=pl['opts'][sid]
        assert row[1:4]==[n,i,sid] and spec['id']==i
        eax=1 if cfg['dead_source_only'] else seed
        assert row[4]==(eax*n)&M and row[5]==row[15]==0 and row[6:8]==[0x400000,(seed+1)&M]
        assert row[10:15]==[0x33445566,(n+8)*int(cfg['requires_synthetic_UD']),flags(seed),0x90000800,eax],(i,row[10:15])
        a,b=t[i*2:i*2+2]
        assert (a['id'],b['id'])==(0,1) and [a['pc'],b['pc']]==pl['pcs']
        assert all(x['type']=='event'and x['dir']==8192 and x['fault']==x['cpl']==0 for x in [a,b])
        assert row[0]==(row[8]-row[9])&65535 and row[0]>0
        scale=pl['profile'][1]/1193182
        clock=row[0]*scale;model=b['tsc']-a['tsc']
        assert 0<model<65536*scale and abs(model-clock)<=max(350,model*.03),(i,clock,model)
        err.append(model-clock)
        if spec['group']<0:count[cfg['name']]+=1;continue
        key=(n,spec['group'],cfg['name'])
        assert spec['rep']==len(cells[key])
        cells[key].append(clock/n)
    assert all(count[k]==4 for k in names)
    pairs=[('LOCK_ADD','ADD'),('UP_inline','ADD'),('UP_detour','UP_inline')]
    if 'NT_active' in names:
        pairs.extend([('NT_guard','NT_active'),('NT_active','NT_gap5'),('NT_active','NT_fused_model'),('NT_active','UP_inline'),('UD_synthetic','UP_inline'),('UD_synthetic','ADD'),('NT_active','UD_synthetic')])
    else:pairs.extend([('XADD','ADD'),('LOCK_XADD','XADD'),('NT_guard','XADD'),('NT_guard','native_detour'),('native_detour','XADD'),('native_one_hop','XADD'),('native_detour','native_one_hop')])
    results=[contrast(cells,n,names,pairs)for n in (384,768)]
    result.update(cells=results,qualified=sum(count.values()),measured=len(err)-sum(count.values()),UD_including_warmup=sum(x[11]for x in r['rows']),max_abs_clock_error=max(map(abs,err)),verified=True)
    emit((folder/'analysis.json').relative_to(D),result)
    print(folder.name,[(x['A'],x['B'],round(x['delta_A_minus_B'],2),x['strong'])for x in results[1]['comparisons']],flush=True)
if __name__=='__main__':
    for nm in sys.argv[1:]:analyze(D/'long486'/nm)

