from v56_common import *
s=(ROOT/'analyze_component_rom_v55.py').read_text().replace('from v55_common import *','from v56_common import *')
s=s.replace("OUT/'native-components'/name","OUT/'FLAGS-PIT'/name").replace("OUT/'native-components/PIT-predeclared.json'","OUT/'FLAGS-PIT/predeclared.json'")
s=s.replace("'0x55c0d00d'","'0x56f1d00d'").replace("'PIT-boundaries.jsonl'","'boundaries.jsonl'")
s=s.replace("assert row[4:7]==([n*(n-1)//2,n,0]if case==1 else[n,0,0])",
    "assert row[4:7]==([((spec['seed']&0xfffff000)*n)&0xffffffff,0,spec['seed']]if case==0 else[n*(n+1)//2,n,spec['seed']])")
s=s.replace("component_saving_gate_passed=all(gates.values())if case!=2 else False,\n                cold_penalty_cycles=-med if case==2 else None)",
    "component_saving_gate_passed=all(gates.values()),\n                penalty_cycles=max(0,-med))")
start=s.index("    debug=result['debug_counts']")
s=s[:start]+'''    emit('FLAGS-PIT/'+name+'-analysis.json',dict(passed_integrity=True,plan_sha256=sha(OUT/'FLAGS-PIT/predeclared.json'),
        source_result_sha256=sha(folder/'reports/rom/result.json'),boundary_trace_sha256=sha(folder/'boundaries.jsonl'),
        CPU=cpu,all_samples=values,contrasts=contrasts,cells=cells,clock_checks=clockerrors,
        scope=plan['scope'],physical_386_hardware_not_tested=True,not_NT4_API_or_OS_performance=True,
        flags_only_domains_not_unconditional_native_substitutions=True,
        byte_qualification_sha256=sha(OUT/'FLAGS-PIT/independent-byte-qualification.json'),
        no_system_admission_or_integration=True,all_samples_and_negative_timings_retained=True))
    for c in cells:print(c['case_name'],'N',c['n'],'saving',round(c['median_saving_cycles'],4),'AA/BB95',round(c['AA_BB_absolute_p95'],4),'gate',c['component_saving_gate_passed'],flush=True)

if __name__=='__main__':main(sys.argv[1])
'''
put(ROOT/'analyze_FLAGS_PIT_v56.py',s.encode())
print('New analyzer prepared with unchanged statistical gates and explicit new checksums')
