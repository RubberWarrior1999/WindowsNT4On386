"""Analyze the independently predeclared high-priority precision campaign."""
from v53_common import *
from inspect_installed_boot import FAT16
from analyze_DDRAW_timing_v53 import timing_oracle,quantile
from analyze_DDRAW_owned_v53 import journal
from collections import Counter,defaultdict
import statistics,random

def main():
    name=sys.argv[1];folder=OUT/name
    meta=read(OUT/(name+'-result.json'));protocol=read(OUT/'DDRAW-function-precision-predeclared.json')
    build=read(OUT/'DDRAW-function-precision-build.json')
    assert not (OUT/'active-vm.lock').exists() and meta['diagnostic_completed']
    assert meta['diagnostic_exe_sha256']==build['exe_sha256']
    assert meta['CPU']['status']=='OBSERVED' and meta['CPU']['family']=='am386dx'
    assert meta['CPU']['hz']==40000000 and meta['CPU']['cpu_use_dynarec']==0
    assert protocol['source_sha256']==sha(ROOT/'DDRAW_function_precision_v53.c')==build['source_sha256']
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:
        for filename in ['V53TIM.BIN','V53DBG.BIN']:
            target=folder/filename;data=fs.content('/'+filename)
            if target.exists():assert target.read_bytes()==data
            else:put(target,data)
    finally:fs.close()
    child,child_rows=journal(folder/'V53DD.BIN',0x53ddda7a)
    parent,events=journal(folder/'V53DBG.BIN',0x53dbda7a)
    assert child[2]==parent[2]==0 and child[3]==0x53ddd00d and parent[3]==0x53dbd00d
    assert not child_rows and Counter(r[0] for r in events)=={30:1,31:1,32:1}
    raw=(folder/'V53TIM.BIN').read_bytes();assert len(raw)==131072
    words=struct.unpack('<32768I',raw)
    assert words[:6]==(0x5354da7a,384,0,0x5354d00d,1193182,0)
    assert words[6:8]==(128,2) and words[10:14]==(1,1,1,1)
    assert words[8] and words[9]<0x7fffffff
    rows=[];groups=defaultdict(list);seen=set();addresses=set()
    for i in range(384):
        r=list(words[64+i*32:64+(i+1)*32])
        dim,w,h,n,pair,order,group,phase,arm=r[:9]
        assert dim==0 and (w,h)==(4,4) and n in protocol['lengths']
        assert pair in [0,1,2] and order in [0,1] and group<8 and phase<4
        wanted=2*((((phase^(phase>>1))&1)^order) if pair==0 else 0 if pair==1 else 1)
        assert arm==wanted and r[10]<0x80000000 and r[11:13]==[0,0]
        assert r[13]==timing_oracle(w,h,n) and r[14:16]==[0x40048d if arm else 0x3c06b]*2
        assert r[21:25]==[1,1,2,128]
        assert r[16]==child[4]+0x1b14a and r[17]==child[4]+0x1b17c
        assert r[18]%4096==0 and r[19:21]==[12,4096]
        key=(n,pair,order,group,phase);assert key not in seen;seen.add(key)
        addresses.add(tuple(r[16:21]))
        ticks=r[9]+(r[10]<<32);assert ticks>0
        row=dict(id=i+1,n=n,pair=pair,order=order,group=group,phase=phase,arm=arm,
            ticks=ticks,inclusive_model_cycles_per_call=ticks*40000000/1193182/n)
        rows.append(row);groups[key[:-1]].append(row)
    assert len(groups)==96 and len(addresses)==1
    contrasts=[];cells=[];rng=random.Random(protocol['bootstrap_seed'])
    for key,values in sorted(groups.items()):
        n,pair,order,group=key;values.sort(key=lambda r:r['phase'])
        assert [r['phase'] for r in values]==[0,1,2,3]
        if pair==0:
            delta=statistics.mean(r['inclusive_model_cycles_per_call'] for r in values if r['arm']==0)-statistics.mean(r['inclusive_model_cycles_per_call'] for r in values if r['arm']==2)
        else:delta=(values[0]['inclusive_model_cycles_per_call']+values[3]['inclusive_model_cycles_per_call']-values[1]['inclusive_model_cycles_per_call']-values[2]['inclusive_model_cycles_per_call'])/2
        contrasts.append(dict(n=n,pair=pair,order=order,group=group,difference_cycles=delta))
    for n in protocol['lengths']:
        ab=[r['difference_cycles'] for r in contrasts if r['n']==n and r['pair']==0]
        aa=[abs(r['difference_cycles']) for r in contrasts if r['n']==n and r['pair'] in [1,2]]
        assert len(ab)==16 and len(aa)==32
        samples=[statistics.median(rng.choices(ab,k=len(ab))) for _ in range(protocol['bootstrap_draws'])]
        median=statistics.median(ab);lower=quantile(samples,.025);upper=quantile(samples,.975)
        positive=sum(v>0 for v in ab)/len(ab);aa95=quantile(aa,.95)
        gates=dict(median_over_one_cycle=median>1,lower95_over_one_cycle=lower>1,
            positive_fraction_at_least_90pct=positive>=.9,AA_p95_below_half_AB=aa95<median/2)
        original=statistics.median(r['inclusive_model_cycles_per_call'] for r in rows if r['n']==n and r['pair']==0 and r['arm']==0)
        cells.append(dict(n=n,median_saving_cycles=median,bootstrap95=[lower,upper],
            positive_fraction=positive,AA_absolute_p95=aa95,gates=gates,
            gate_passed=all(gates.values()),primary=n==protocol['primary_length'],
            original_median_inclusive_cycles=original,descriptive_saving_percent=median*100/original,
            all_AB_contrasts=ab,all_AA_absolute_contrasts=aa))
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    result=dict(passed_measurement_integrity=True,records=384,cells=cells,rows=rows,contrasts=contrasts,
        primary_precision_gate_passed=all(c['gate_passed'] for c in cells if c['primary']),
        protocol_sha256=sha(OUT/'DDRAW-function-precision-predeclared.json'),source_sha256=build['source_sha256'],
        guest_process_class=128,guest_thread_priority=2,guest_priorities_restored=True,
        host_priorities_unchanged=True,accepted_functional_and_TF_tests_reused_without_rerun=True,
        all_outliers_retained=True,bootstrap_is_empirical_not_an_independence_proof=True,
        journals=[dict(file=f,sha256=sha(folder/f)) for f in ['V53DD.BIN','V53DBG.BIN','V53TIM.BIN']],
        system_DDRAW_sha256=digest,system_file_unchanged=True,
        scope=protocol['scope'],system_integration=False,system_admission_not_implied=True,CPU=meta['CPU'])
    emit(name+'-precision-analysis.json',result)
    for c in cells:print(name,'N',c['n'],'median',round(c['median_saving_cycles'],4),'AA95',round(c['AA_absolute_p95'],4),'positive',c['positive_fraction'],'gates',c['gate_passed'],flush=True)

if __name__=='__main__':main()
