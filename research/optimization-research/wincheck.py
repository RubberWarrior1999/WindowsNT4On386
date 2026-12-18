from check_bank import *
def subflags(x,y):
    v=(x-y)&M
    sx=x-2**32 if x>=2**31 else x
    sy=y-2**32 if y>=2**31 else y
    return 2|int(x<y)|(4 if (v%256).bit_count()%2==0 else 0)|(16 if (x&15)<(y&15) else 0)|(64 if v==0 else 0)|((v>>24)&128)|(2048 if not -2**31<=sx-sy<2**31 else 0)
def main():
    guard('wincheck',60)
    folder=D/'winpit/am386-dx40';pl,r,t,results=input_files(folder)
    cells=defaultdict(list);qual=Counter();bad=[];seen=Counter()
    for i,(sp,w) in enumerate(zip(pl['rows'],r['rows'])):
        n=sp['n'];k=sp['variant'];v=pl['opts'][k];x=sp['seed'];m=int(x&32768!=0)
        assert i==sp['id'] and k==v['id'] and v['mismatch']==m
        assert w[1:8]==[n,i,k,(x*n)&M,0,0x400000,x|0x8000],(w,x,k)
        assert w[10:]==[0x33445566,m,subflags(x&~32768,x),0x90000800,x,0]
        a,b=t[2*i:2*i+2]
        assert [a['pc'],b['pc']]==pl['pcs'] and (a['id'],b['id'])==(0,1)
        assert all(z['type']=='event'and z['dir']==8192 and z['fault']==z['cpl']==0 for z in [a,b])
        assert w[0]==(w[8]-w[9])&65535 and w[0]
        scale=40000000/1193182;pit=w[0]*scale;model=b['tsc']-a['tsc']
        assert 0<model<65536*scale
        if abs(model-pit)>max(350,.03*model):bad.append((i,model,pit))
        if n==8:qual[k]+=1;continue
        key=(v['site'],m,n,sp['group'],v['mode'])
        assert len(cells[key])==sp['rep']
        cells[key].append(pit/n);seen[m]+=1
    assert len(qual)==24 and set(qual.values())=={4}
    contrasts=[];rng=random.Random(12931)
    for s in sorted({x['site']for x in pl['opts']}):
        for m in (0,1):
            for n in (128,512):
                vals={};noise={}
                for mode in ('stock','direct','eax11','both'):
                    groups=[cells[s,m,n,g,mode] for g in range(6)]
                    noise[mode]=max(abs((a+d-b-c)/2) for a,b,c,d in groups)
                    vals[mode]=list(map(mean,groups))
                for a,b in [('stock','direct'),('stock','eax11'),('stock','both'),('direct','both')]:
                    d=[x-y for x,y in zip(vals[a],vals[b])]
                    boot=[median(rng.choices(d,k=6))for _ in range(10000)]
                    med=median(d);lo=quant(boot,.025);hi=quant(boot,.975);ctrl=max(noise[a],noise[b])
                    contrasts.append(dict(site=s,mismatch=m,n=n,A=a,B=b,saving=med,ci=[lo,hi],control=ctrl,values=d,strong=not bad and med>1 and lo>1 and min(d)>0 and ctrl<med/2,inclusive_A=median(vals[a]),inclusive_B=median(vals[b])))
    results.update(qualified=sum(qual.values()),measured_by_mismatch=seen,clock_bad=bad,contrasts=contrasts,verified=not bad)
    emit('winpit/am386-dx40/analysis.json',results)
    print(len(bad),'bad clocks',bad[:3],seen)
    for c in contrasts:
        if c['n']==512:print(c['site'],c['mismatch'],c['A'],c['B'],round(c['saving'],3),c['strong'])
if __name__=='__main__':main()
