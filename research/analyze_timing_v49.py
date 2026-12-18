from v49_common import *
import statistics as st,math
from collections import defaultdict
def percentile(a,p):
    a=sorted(a);x=(len(a)-1)*p;lo=int(x);return a[lo]+(a[min(lo+1,len(a)-1)]-a[lo])*(x-lo)
def describe(a):
    med=st.median(a);return dict(n=len(a),min=min(a),p05=percentile(a,.05),p25=percentile(a,.25),median=med,p75=percentile(a,.75),p95=percentile(a,.95),p99=percentile(a,.99),max=max(a),IQR=percentile(a,.75)-percentile(a,.25),MAD=st.median(abs(x-med)for x in a))
def main():
    cohorts=[]
    for mode in ['on','off']:
        m=read(OUT/f'timing-{mode}-result.json');raw=(Path(m['folder'])/'V49TIME.BIN').read_bytes();assert hashlib.sha256(raw).hexdigest()==m['journal_sha256'];j=struct.unpack('<131072I',raw);assert j[:4]==(0x4900da7a,3456,1,0x4900d00d)
        starts={};ends={}
        if mode=='on':
            assert sha(m['trace'])==m['trace_sha256']
            for l in Path(m['trace']).read_text().splitlines():
                x=json.loads(l)
                if x['type']=='block_start':assert x['id']not in starts;starts[x['id']]=x
                if x['type']=='block':assert x['id']not in ends;ends[x['id']]=x
            assert len(starts)==len(ends)==3456
        rows=[];groups=defaultdict(list)
        for index in range(3456):
            x=j[128+index*24:152+index*24];op,pair,length,order,b,v,n,lo,hi,word,checksum,ts,te,pc,ca,cb,priority,times,epoch,pcclass,gtok,cpulo,cpuhi,tid=x
            assert n==[64,256,1024][length]and b<8 and v==(((b^(b>>1))&1)^order)and pcclass==(128 if priority else 32)and gtok==1
            delta=[1,-1,7][op];want=n*(n+1)//2 if op==0 else -n*(n+1)//2 if op==1 else 7*n*(n-1)//2
            assert word==(delta*n)&0xffffffff and checksum==want&0xffffffff
            ticks=lo+(hi<<32);r=dict(id=index+1,op=op,pair=pair,order=order,block=b,variant=v,n=n,priority=priority,GetThreadTimes=times,epoch=epoch,ticks=ticks,cycles_per_call=ticks*40000000/1193182/n,tick_ms=(te-ts)&0xffffffff,CPU_100ns=cpulo+(cpuhi<<32)if times else None)
            if mode=='on':
                a=starts[index+1];z=ends[index+1];span=z['end_tsc']-a['start_tsc'];covered=sum(z['bins']);assert 0<=covered<=span and z['IRQ_delivery_cycles']<=span
                r['ledger']=dict(span=span,bins=z['bins'],unknown_gap=span-covered,IRQ_deliveries=z['IRQ_deliveries'],epilogue_charge_when_IRQ_delivered=z['IRQ_delivery_cycles'],faults=z['faults'],PCR_changes=z['PCR_changes'])
            rows.append(r);groups[(op,pair,n,order,priority,times,epoch)].append(r)
        summaries=[]
        for key,a in groups.items():
            a.sort(key=lambda r:r['block']);op,pair,n,order,priority,times,epoch=key;ds=[]
            for k in range(0,8,4):ds.append(st.mean(x['cycles_per_call']for x in a[k:k+4]if x['variant']==0)-st.mean(x['cycles_per_call']for x in a[k:k+4]if x['variant']==1))
            summaries.append(dict(op=op,pair=pair,n=n,order=order,priority=priority,GetThreadTimes=times,epoch=epoch,cycles_saved=st.median(x['cycles_per_call']for x in a if not x['variant'])-st.median(x['cycles_per_call']for x in a if x['variant']),group_differences=ds,distribution=describe([x['cycles_per_call']for x in a])))
        factors=[]
        for priority in [0,1]:
            for times in [0,1]:
                for epoch in [0,1]:
                    for n in [64,256,1024]:
                        a=[abs(v)for x in summaries if x['pair']in[1,2]and (x['priority'],x['GetThreadTimes'],x['epoch'],x['n'])==(priority,times,epoch,n)for v in x['group_differences']]
                        factors.append(dict(priority=priority,GetThreadTimes=times,epoch=epoch,n=n,absolute_AA_group_cycles=describe(a)))
        cohorts.append(dict(mode=mode,rows=rows,summaries=summaries,factors=factors))
    assert read(OUT/'timing-on-result.json')['journal_sha256']==read(OUT/'timing-off-result.json')['journal_sha256']
    extremes=sorted(cohorts[0]['rows'],key=lambda r:r['cycles_per_call'],reverse=True)[:24]
    emit('factorial-timing-analysis.json',dict(cohorts=cohorts,byte_identical_on_off_journals=True,rows_per_boot=3456,all_outliers_retained=True,extreme_blocks=extremes,
        kernel_bins_are_PCR_publication_classification_not_exclusive_thread_CPU=True,
        bins=['target user instructions','other user instructions','kernel with target PCR publication','kernel with other PCR publication','HLT dispatch','unknown'],
        IRQ_epilogue_charge_not_full_ISR_time=True,DPC_exclusive_time_certified=False,exact_switch_boundary_certified=False,
        unknown_fetch_commit_gaps_retained=True,elapsed_PIT_not_sum_of_nested_API_latencies=True,GetThreadTimes_quantized=True,physical_hardware_independence=False,
        method_sources=[dict(path=str(p),sha256=sha(p))for p in [ROOT.parent/'486-optimization-lab/execution_ledger_contract_r11.py',ROOT.parent/'xp386-port/scheduler_accounting_v55.py']]))
    print('factorial PASS: journals identical; all 6912 rows validated',flush=True)
    for n in [64,256,1024]:
        a=[abs(d)for s in cohorts[0]['summaries']if s['n']==n and s['pair']in[1,2]for d in s['group_differences']];print('AA',n,describe(a),flush=True)
    print('extremes',[(r['id'],round(r['cycles_per_call'],2),r['n'],r['ledger'])for r in extremes[:4]],flush=True)
if __name__=='__main__':main()
