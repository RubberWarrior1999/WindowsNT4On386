"""Apply the unchanged, predeclared large-effect gate; retain every sample."""
from v51_common import *
import statistics as st
import random
from collections import defaultdict
from analyze_timing_v49 import describe,percentile

def main():
    protocol=read(OUT/'AddRef-timing-predeclared.json');boots=[]
    for name in ['AddRef-timing-periodic386-r2','AddRef-timing-quiet386-r1']:
        meta=read(OUT/(name+'-result.json'));folder=Path(meta['folder']);raw=(folder/'V51REF.BIN').read_bytes()
        assert sha(folder/'V51REF.BIN')==meta['journal_sha256'];j=struct.unpack('<65536I',raw)
        assert j[:4]==(0x5101da7a,1536,0,0x5101d00d)
        assert j[6]==0x62000000 and j[4]+(j[5]<<32)==1193182
        actual=meta['CPU'];assert actual['status']=='OBSERVED' and actual['hz']==40000000
        rows=[];groups=defaultdict(list);seen=set()
        for index in range(j[1]):
            x=j[64+index*24:88+index*24];epoch,n,pair,order,group,phase,arm,lo,hi,count,checksum,want,ok,t0,t1,pc,priority,tid,align,c0,c1=x[:21]
            key=(epoch,n,pair,order,group,phase);assert key not in seen;seen.add(key)
            assert epoch in[0,1]and n in protocol['lengths']and pair in[0,1,2]and order in[0,1]and group<8 and phase<4
            assert arm==((((phase^(phase>>1))&1)^order)if pair==0 else 0 if pair==1 else 1)
            assert ok==1 and count==256+n and checksum==want==n*256+n*(n+1)//2
            assert pc==0x62000000 and tid==j[7] and align==0 and priority==[32,128][epoch]
            assert (c0,c1)==((0x56,0xff)if arm==0 else(0x8b,0xce))
            ticks=lo+(hi<<32);r=dict(id=index+1,epoch=epoch,n=n,pair=pair,order=order,group=group,phase=phase,arm=arm,ticks=ticks,cycles=ticks*40000000/1193182/n,elapsed_tick_ms=(t1-t0)&0xffffffff)
            rows.append(r);groups[key[:-1]].append(r)
        assert len(groups)==384 and len(rows)==1536
        contrasts=[]
        for key,values in sorted(groups.items()):
            values.sort(key=lambda r:r['phase']);assert [r['phase']for r in values]==list(range(4))
            epoch,n,pair,order,group=key
            if pair==0:diff=st.mean(r['cycles']for r in values if r['arm']==0)-st.mean(r['cycles']for r in values if r['arm']==1)
            else:diff=st.mean(values[p]['cycles']for p in[0,3])-st.mean(values[p]['cycles']for p in[1,2])
            contrasts.append(dict(epoch=epoch,n=n,pair=pair,order=order,group=group,cycles=diff))
        cells=[];rng=random.Random(protocol['bootstrap_seed'])
        for n in protocol['lengths']:
            ab=[x['cycles']for x in contrasts if x['n']==n and x['pair']==0]
            aa=[abs(x['cycles'])for x in contrasts if x['n']==n and x['pair']in[1,2]]
            bootstrap=[st.median(rng.choices(ab,k=len(ab)))for _ in range(protocol['bootstrap_draws'])]
            low=percentile(bootstrap,.025);high=percentile(bootstrap,.975);median=st.median(ab);positive=sum(x>0 for x in ab)/len(ab);aa95=percentile(aa,.95)
            passed=median>=500 and low>=500 and positive>=.90 and aa95<median/2
            cells.append(dict(n=n,AB=describe(ab),AA_absolute=describe(aa),empirical_bootstrap_median_interval=[low,high],positive_fraction=positive,large_effect_gate_passed=passed,primary=n in protocol['primary_lengths']))
        runtime=read(folder/'reports/run/result.json');quiet='quiet'in name
        capture=dict(policy='quiet'if quiet else'periodic',audit=runtime.get('quiet_capture_audit'))
        if quiet:
            assert runtime['quiet_capture_ready_attested'];audit=runtime['quiet_capture_audit']
            assert any(a.get('marker',[0,0])[1:2]==[1]for a in audit)
            assert any(a.get('marker',[0,0])[1:2]==[2]for a in audit)
            assert all(not(a['full_RAM_capture']and a.get('marker',[0,0])[1:2]==[3])for a in audit)
        boots.append(dict(name=name,journal_sha256=sha(folder/'V51REF.BIN'),rows=rows,contrasts=contrasts,cells=cells,capture=capture,primary_passed=all(x['large_effect_gate_passed']for x in cells if x['primary'])))
    passed=all(b['primary_passed']for b in boots)
    emit('AddRef-controlled-timing.json',dict(protocol_sha256=sha(OUT/'AddRef-timing-predeclared.json'),
        decision='Large private-component saving confirmed under the predeclared gate'if passed else'Predeclared large-effect gate not met',
        saving_confirmed=passed,boots=boots,total_new_samples=3072,all_outliers_retained=True,
        journals_byte_identical=boots[0]['journal_sha256']==boots[1]['journal_sha256'],
        same_address=True,same_caller=True,AA_controls=True,ABBA_BAAB=True,
        exclusive_context_IRQ_DPC_attribution_not_used=True,
        raw_SEH_real_object_ownership_or_system_admission_not_implied=True,
        one_cycle_gate_for_small_effects_remains_unchanged=True))
    print('Predeclared AddRef timing gate:',passed,flush=True)
    for b in boots:print(b['name'],[(x['n'],x['AB']['median'],x['AA_absolute']['p95'],x['large_effect_gate_passed'])for x in b['cells']],flush=True)

if __name__=='__main__':main()
