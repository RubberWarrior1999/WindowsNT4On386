"""Keep the per-boot admission gate; pooled summaries cannot erase a failed boot."""
from v53_common import *
import statistics,random
from analyze_DDRAW_timing_v53 import quantile

def main():
    protocol=read(OUT/'DDRAW-function-timing-predeclared.json')
    names=['DDRAW-function-timing386-r1','DDRAW-function-timing386-r2']
    records=[];pids=[];ab=[];aa=[]
    for name in names:
        result=read(OUT/(name+'-timing-analysis.json'))
        runtime=read(OUT/name/'reports/run/result.json');pids.append(runtime['pid'])
        meta=read(OUT/(name+'-result.json'))
        assert result['passed_functional_and_debug'] and result['records']==576
        assert result['source_sha256']==protocol['source_sha256']
        assert result['CPU']['family']=='am386dx' and result['CPU']['hz']==40000000 and result['CPU']['cpu_use_dynarec']==0
        assert meta['diagnostic_exe_sha256']==read(OUT/'DDRAW-function-timing-build.json')['exe_sha256']
        a=next(c for c in result['cells'] if (c['dimension'],c['length'],c['pair'])==(0,1024,0))
        ab.extend(a['all_group_differences_cycles'])
        for cell in result['cells']:
            if cell['dimension']==0 and cell['length']==1024 and cell['pair'] in [1,2]:aa.extend(cell['all_group_differences_cycles'])
        records.append(dict(name=name,PID=runtime['pid'],primary=result['primary'],
            analysis_sha256=sha(OUT/(name+'-timing-analysis.json')),journal_sha256=sha(OUT/name/'V53TIM.BIN')))
    assert len(set(pids))==2
    assert len(ab)==16 and len(aa)==32
    rng=random.Random(5301);samples=[statistics.median(rng.choices(ab,k=len(ab))) for _ in range(20000)]
    passed=all(r['primary']['per_boot_precision_gate_passed'] for r in records)
    emit('DDRAW-two-boot-timing-decision.json',dict(complete=True,saving_confirmed_under_predeclared_gate=passed,
        protocol_sha256=sha(OUT/'DDRAW-function-timing-predeclared.json'),boots=records,records=1152,
        primary_pooled_descriptive=dict(median_cycles=statistics.median(ab),
            bootstrap95=[quantile(samples,.025),quantile(samples,.975)],
            positive_fraction=sum(v>0 for v in ab)/len(ab),absolute_AA_p95=quantile([abs(v) for v in aa],.95)),
        pooled_summary_does_not_override_per_boot_gate=True,all_outliers_and_failed_gates_preserved=True,
        scope=protocol['scope'],public_API_and_global_NT4_speed_not_claimed=True,
        system_integration=False,system_admission_not_implied=True))
    print('Two-boot timing gate:',passed,'; both boots and every outlier retained',flush=True)

if __name__=='__main__':main()
