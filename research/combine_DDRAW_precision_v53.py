"""Decide only from both predeclared precision boots; retain the failed pilot."""
from v53_common import *
from analyze_DDRAW_timing_v53 import quantile
import statistics,random

def main():
    protocol=read(OUT/'DDRAW-function-precision-predeclared.json')
    names=['DDRAW-function-precision386-r1','DDRAW-function-precision386-r2']
    boots=[];pids=[];all_ab=[];all_aa=[];measured_calls=0
    for name in names:
        result=read(OUT/(name+'-precision-analysis.json'))
        runtime=read(OUT/name/'reports/run/result.json');pids.append(runtime['pid'])
        assert result['passed_measurement_integrity'] and result['records']==384
        assert result['protocol_sha256']==sha(OUT/'DDRAW-function-precision-predeclared.json')
        primary=next(c for c in result['cells'] if c['primary'])
        all_ab.extend(primary['all_AB_contrasts']);all_aa.extend(primary['all_AA_absolute_contrasts'])
        measured_calls+=sum(r['n'] for r in result['rows'])
        boots.append(dict(name=name,PID=runtime['pid'],primary=primary,
            precision_gate_passed=result['primary_precision_gate_passed'],
            analysis_sha256=sha(OUT/(name+'-precision-analysis.json')),
            timing_journal_sha256=sha(OUT/name/'V53TIM.BIN'),CPU=result['CPU']))
    assert len(set(pids))==2 and len(all_ab)==32 and len(all_aa)==64
    passed=all(b['precision_gate_passed'] for b in boots)
    rng=random.Random(5303);bootstrap=[statistics.median(rng.choices(all_ab,k=len(all_ab))) for _ in range(20000)]
    emit('DDRAW-precision-decision.json',dict(complete=True,
        saving_confirmed_for_predeclared_component_domain=passed,
        protocol_sha256=sha(OUT/'DDRAW-function-precision-predeclared.json'),boots=boots,
        timing_records=768,measured_loop_calls=measured_calls,
        pooled_descriptive=dict(median_saving_cycles=statistics.median(all_ab),
            bootstrap95=[quantile(bootstrap,.025),quantile(bootstrap,.975)],
            positive_fraction=sum(v>0 for v in all_ab)/len(all_ab),AA_absolute_p95=quantile(all_aa,.95)),
        pooled_statistics_do_not_override_per_boot_gates=True,
        failed_pilot_preserved=True,failed_pilot_decision_sha256=sha(OUT/'DDRAW-two-boot-timing-decision.json'),
        domain=dict(dimensions=[4,4],primary_length=16384,guest_process_class=128,guest_thread_priority=2,
            native_internal_function='DDRAW.DLL RVA 0x1B00C',candidate_sites=[0x1b14a,0x1b17c],
            same_address_owned_raster=True,own_child_debugger=True,
            CPU='86Box observed Am386-DX40 interpreter, dynarec off',
            inclusive_time=True,physical_hardware_or_general_public_API_speed_not_claimed=True),
        all_outliers_preserved=True,all_gates_unchanged=True,system_integration=False,
        system_admitted=False,ISO_promoted=False))
    print('Precision campaign component-only gate:',passed,flush=True)
    for b in boots:print(b['name'],b['primary']['median_saving_cycles'],b['primary']['AA_absolute_p95'],b['primary']['gates'],flush=True)

if __name__=='__main__':main()
