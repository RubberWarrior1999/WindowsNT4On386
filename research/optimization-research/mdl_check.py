from check_bank import *
def main():
    guard('mdl-check',40)
    folder=D/'mdlpit/am386-dx40'
    pl,r,t,results=input_files(folder)
    names=pl['names'];cells=defaultdict(list);qual=Counter()
    for i,(sp,w) in enumerate(zip(pl['rows'],r['rows'])):
        n=sp['n'];k=sp['variant']
        va,l,size,off=pl['inputs'][sp['seed']]
        assert off==va%4096
        assert size==32+4*((((l-1)&M)+off >>12)&65535)
        if l>0:assert size==28+4*((l+off+4095)//4096)
        assert w[1:6]==[n,i,k,(size*n)&M,0] and w[6]&~16==2 and w[7]==0
        assert w[10:]==[size&65535,8,va-off,l,off,0]
        a,b=t[i*2:i*2+2]
        assert [a['pc'],b['pc']]==pl['pcs'] and (a['id'],b['id'])==(0,1)
        assert all(z['type']=='event'and z['dir']==8192 and z['fault']==z['cpl']==0 for z in [a,b])
        assert w[0]==(w[8]-w[9])&65535 and w[0]
        scale=40000000/1193182;pit=w[0]*scale;model=b['tsc']-a['tsc']
        assert 0<model<65536*scale and abs(model-pit)<=max(350,model*.03)
        if n==8:qual[k]+=1;continue
        key=(n,sp['group'],names[k])
        assert len(cells[key])==sp['rep']
        cells[key].append(pit/n)
    assert len(qual)==3 and set(qual.values())=={8}
    results.update(qualified=24,measured=288,verified=True,cells=[contrast(cells,n,names,[(names[0],names[1]),(names[0],names[2]),(names[1],names[2])])for n in (64,256)])
    emit('mdlpit/am386-dx40/analysis.json',results)
    for v in results['cells']:
        print(v['n'],[(x['B'],x['delta_A_minus_B'],x['strong']) for x in v['comparisons']])
if __name__=='__main__':main()
