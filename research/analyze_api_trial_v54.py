from v54_common import *
from collections import defaultdict
import statistics,random
from analyze_DDRAW_timing_v53 import quantile
from inspect_installed_boot import FAT16

def expected_hash(pitch,n):
    original=bytearray(pitch*13)
    for y in range(13):
        for x in range(pitch):original[y*pitch+x]=(x*13+y*29+7)&255 if x<51 else 0xa5
    result=original[:]
    for y in range(2,12):
        for x in range(2,16):
            k=min(n,x-1,y-1)
            result[y*pitch+x*3:y*pitch+x*3+3]=original[(y-k)*pitch+(x-k)*3:(y-k)*pitch+(x-k)*3+3]
    value=2166136261
    for b in result:value=((value^b)*16777619)&0xffffffff
    return value

def main():
    name=sys.argv[1];folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    protocol=read(OUT/'api-trial-predeclared.json')
    assert not LOCK.exists() and not (OUT/'active-vm.lock').exists() and meta['diagnostic_completed']
    assert meta['CPU']['status']=='OBSERVED' and meta['CPU']['hz']==40000000 and meta['CPU']['cpu_use_dynarec']==0
    raw=(folder/'V54API.BIN').read_bytes();assert len(raw)==65536
    j=struct.unpack('<16384I',raw)
    assert j[:6]==(0x54aada7a,384,0,0x54aad00d,1193182,0) and j[10:12]==(1,0)
    records=[];groups=defaultdict(list);seen=set();identities=set()
    for i in range(384):
        r=list(j[64+i*32:96+i*32]);n,pair,order,group,phase,arm=r[:6]
        assert n in protocol['lengths'] and pair in [0,1,2] and order in [0,1] and group<8 and phase<4
        key=(n,pair,order,group,phase);assert key not in seen;seen.add(key)
        assert arm==((((phase^(phase>>1))&1)^order) if pair==0 else 0 if pair==1 else 1)
        assert r[8:10]==[0,0] and r[10]==expected_hash(r[15],n)
        assert r[11]==(0x40048d if arm else 0x03c06b) and r[12]==0x03c06b
        assert r[13:21]==[17,13,52,2,1,1,128,2] and r[23]==0
        identities.add((r[21],r[22]));assert r[22]==j[7]==j[6]+0x1b14a
        ticks=r[6]+(r[7]<<32);assert ticks>0 and r[7]<0x80000000
        item=dict(id=i+1,n=n,pair=pair,order=order,group=group,phase=phase,arm=arm,ticks=ticks,cycles=ticks*40000000/1193182/n)
        records.append(item);groups[key[:-1]].append(item)
    assert len(groups)==96 and len(identities)==1
    contrasts=[]
    for (n,pair,order,group),values in sorted(groups.items()):
        values.sort(key=lambda r:r['phase']);assert [r['phase'] for r in values]==[0,1,2,3]
        if pair==0:delta=statistics.mean(r['cycles'] for r in values if r['arm']==0)-statistics.mean(r['cycles'] for r in values if r['arm']==1)
        else:delta=(values[0]['cycles']+values[3]['cycles']-values[1]['cycles']-values[2]['cycles'])/2
        contrasts.append(dict(n=n,pair=pair,order=order,group=group,cycles=delta))
    rng=random.Random(protocol['bootstrap_seed']);cells=[]
    for n in protocol['lengths']:
        ab=[r['cycles'] for r in contrasts if r['n']==n and r['pair']==0]
        aa=[abs(r['cycles']) for r in contrasts if r['n']==n and r['pair'] in [1,2]]
        assert len(ab)==16 and len(aa)==32
        samples=[statistics.median(rng.choices(ab,k=len(ab))) for _ in range(protocol['bootstrap_draws'])]
        med=statistics.median(ab);low=quantile(samples,.025);high=quantile(samples,.975);aa95=quantile(aa,.95);positive=sum(x>0 for x in ab)/len(ab)
        gates=dict(median_over_one_cycle=med>1,lower95_over_one_cycle=low>1,positive_fraction_at_least_90pct=positive>=.9,AA_p95_below_half_AB=aa95<med/2)
        baseline=statistics.median(r['cycles'] for r in records if r['n']==n and r['pair']==0 and r['arm']==0)
        cells.append(dict(n=n,primary=n==1024,median_saving_cycles=med,bootstrap95=[low,high],AA_absolute_p95=aa95,
            positive_fraction=positive,reference_median_cycles=baseline,descriptive_percent=med*100/baseline,
            gates=gates,per_boot_gate_passed=all(gates.values()),all_AB_contrasts=ab,all_AA_absolute_contrasts=aa))
    fs=FAT16(WORK/'disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    emit(name+'-analysis.json',dict(passed_integrity=True,site=0x1b14a,unmodified_other_site=0x1b17c,
        records=records,contrasts=contrasts,cells=cells,timing_samples=384,
        primary_per_boot_gate_passed=all(c['per_boot_gate_passed'] for c in cells if c['primary']),
        required_independent_boots=2,confirmed_API_saving=False,
        reason='A single exploratory API boot does not establish two-boot confirmation; failed gates must remain failed',
        scope='Inclusive native Blt API loop, 17x13 24-bpp self-surface; HIGH/HIGHEST guest; COW process only',
        source_sha256=sha(ROOT/'DDRAW_api_trial_v54.c'),protocol_sha256=sha(OUT/'api-trial-predeclared.json'),
        journal_sha256=sha(folder/'V54API.BIN'),system_DDRAW_sha256=digest,
        all_samples_and_outliers_retained=True,system_file_unchanged=True,
        system_candidate_admitted=False,system_candidate_integrated=False))
    for c in cells:print('API 1B14A N',c['n'],'saving',round(c['median_saving_cycles'],4),'AA95',round(c['AA_absolute_p95'],4),'positive',c['positive_fraction'],'gates',c['per_boot_gate_passed'],flush=True)

if __name__=='__main__':main()
