"""Validate completed guest benchmarks and preserve measured evidence."""
from cas_syscall_lab import *
from verify_runtime_v17 import PresentCapture
from prepare_static_vm_v14 import digest
def main():
    rows=[];m=json.loads((OUT/'cas-study.json').read_text());iterations=20000 if QUIET else 4000
    labels=[('cas-quiet-386-boot1',3),('cas-quiet-native486-boot1',4)] if QUIET else [('cas-lab-386-boot2',3),('cas-lab-native486-boot2',4)]
    if len(sys.argv)>1:labels=[(sys.argv[1],3)]
    for label,family in labels:
        c=PresentCapture(label,OUT);s=c.summary;assert s['bugcheck']==['0x0']*5
        names={p['name'] for p in s['processes']};assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<=names
        stats=s['cas_lab'];log=stats['log'];assert log[7][:2]==[0xcace600d,iterations],stats
        assert log[6][:2]==[0,44],('Semantic/public query/paging/protocol failure',label,log[6])
        freq=log[5][0]+(log[5][1]<<32);assert freq>0
        phases=[];previous=log[4][2:4]
        for i,name in enumerate(['old-success','helper-success','old-failed-comparison','helper-failed-comparison']):
            lo,hi,ud,fast=log[i];elapsed=lo+(hi<<32);delta=[ud-previous[0],fast-previous[1]];previous=[ud,fast]
            expected=[iterations,0] if family==3 and i%2==0 else [0,iterations] if family==3 else [0,0]
            if QUIET:expected=[0,0]
            assert delta==expected,(label,name,delta,expected)
            phases.append(dict(name=name,ticks=elapsed,microseconds_per_operation=elapsed/freq*1e6/iterations,ud_calls=delta[0] if not QUIET else None,helper_calls=delta[1] if not QUIET else None))
        if family==3:assert stats['mm_calls']>=2 and stats['errors']==1,'Demand-zero crossing and explicit invalid pointer must execute'
        else:assert stats['fast_calls']==stats['ud_calls']==stats['mm_calls']==stats['errors']==0
        assert c.read(0xffdff138,1)[0]==family
        if QUIET:
            assert c.read(c.base+m['kernel']['stats_rva']+16,1)[0]==(1 if family==3 else 0)
            old=pefile.PE(str(BASE/'ntoskrnl.exe'));hook=m['kernel']['original_ud_hook_rva'];assert c.read(c.base+hook,6)==old.get_data(hook,6)
        assert c.read(c.base+m['kernel']['gate_rva'],m['kernel']['gate_size'])==c.pe.get_data(m['kernel']['gate_rva'],m['kernel']['gate_size'])
        ep=int(next(x['eprocess'] for x in s['processes'] if x['name']=='winlogon.exe'),16);cr3=c.val(ep+0x18)
        kbase=0x77f00000;p=pefile.PE(str(OUT/'user/kernel32.dll'))
        assert c.read(kbase+0x5154,11,cr3)==p.get_data(0x5154,11)
        assert c.read(kbase+m['user']['entry_rva'],m['user']['entry_size'],cr3)==p.get_data(m['user']['entry_rva'],m['user']['entry_size'])
        cache=c.read(kbase+m['user']['cache_rva'],1,cr3)[0];assert cache==(1 if family==3 else 2)
        row=dict(label=label,cpu_family=family,engine=s['engine'],invisible=s['invisible'],frequency_hz=freq,phases=phases,
                 success_speedup=phases[0]['ticks']/phases[1]['ticks'],failed_comparison_speedup=phases[2]['ticks']/phases[3]['ticks'],
                 benchmark_done=True,semantic_error_mask=log[6][0],public_basic_query_return_length=log[6][1],stats=stats,
                 original_cmpxchg_bytes_exact=True,loaded_wrapper_exact=True,cache=cache,bugcheck=s['bugcheck'],processes=sorted(names))
        rows.append(row)
    active=digest(ROOT/'vm/original-386/disk-386-v19.img');assert active=='e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744'
    report=dict(prototype_only=True,active_v19_sha256=active,active_v19_unchanged=True,results=rows,
                limits=['Instrumented emulators, not physical hardware timings or a system-wide speedup.','COW is modeled in unit tests; this guest workload checks demand-zero pages crossing a boundary.','Research RtlRaiseStatus wrapper does not promise original access-violation context/parameters.','Single 386 CPU, ordinary RAM below 32 MiB, no NMI/DMA writers; NT4 UP build only.'])
    (OUT/('measurement.json' if len(sys.argv)==1 else sys.argv[1]+'-measurement.json')).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
