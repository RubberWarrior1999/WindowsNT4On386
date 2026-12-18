"""Reuse sealed NT4 measurements, keeping workload/version and observer limits explicit."""
from v55_common import *
from collections import defaultdict

def main():
    path=ROOT/'superopt-v43/Windows-analysis.json';analysis=read(path);cohorts=[]
    current=sha(REF/'sources/kernel32.dll')
    for row in analysis['results']:
        if row['status']!='QUALIFIED_NEW_EXPERIMENT'or row['CPU']!='am386-dx40':continue
        profile=row['profile'];image=profile['images']['kernel32.dll'];assert image['sha256']==current
        selected=[]
        for t in profile['target_counters']:
            if t['module']=='kernel32.dll'and t['kind']=='export-entry'and 'Interlocked'in t.get('export',''):
                assert t['source_sha256']==current and t['hits']==t['attempts']
                selected.append(t)
        if not selected:continue
        grouped={}
        for r in profile['rows']:
            if r['module']!='kernel32.dll'or r['rva']not in[0x511a,0x512e,0x5169,0x5159]:continue
            key=(r['rva'],r['instruction'],r['phase_name'],r['benchmark_diagnostic'])
            if key not in grouped:grouped[key]=dict(RVA=r['rva'],instruction=r['instruction'],phase=r['phase_name'],
                diagnostic_benchmark=r['benchmark_diagnostic'],attempts=0,UD_vector_requests=0,opcode_dispatch_debit=0)
            g=grouped[key]
            for out,inp in[('attempts','attempts'),('UD_vector_requests','UD'),('opcode_dispatch_debit','opcode_debit')]:g[out]+=r[inp]
        results=[dict(export=t['export'],RVA=t['rva'],hits=t['hits'],expected=t['expected'],
            mismatches=t['mismatch'],unreadable=t['unreadable'],context_overflow=t['context_overflow'],
            contexts=t['contexts'],metric=t['metric'])for t in selected]
        cohorts.append(dict(case=row['case'],source_result_sha256=row['source_result_sha256'],
            CPU=row['effective_CPU'],KERNEL32_sha256=current,entry_observations=results,
            actual_UD_by_phase=list(grouped.values()),passive_coverage=profile['passive_coverage'],
            loaded_image_range_binding_not_allocation_generation_certificate=True,
            sample_includes_intentional_diagnostic_calls_not_representative_desktop_frequency=True,
            entry_byte_attestation_and_short_opcode_family_profile_are_different_instruments=True,
            opcode_dispatch_debit_not_total_assistance_cost=True,
            no_historical_timing_or_benefit_recertified_by_this_reuse=True))
    assert cohorts
    emit('historical-active-user-frequency.json',dict(source_analysis=str(path.relative_to(ROOT)),
        source_analysis_sha256=sha(path),current_Kernel32_sha256=current,cohorts=cohorts,
        accepted_test_replayed=False,new_VM_started=False,
        historical_available_evidence_not_new_v55_workload=True,
        current_native_kernel_fallback_and_detector_frequencies_remain_unmeasured=True,
        current_v55_aggregate_workload_still_required=True,
        global_OS_frequency_rate_or_saving_not_established=True))
    for c in cohorts:
        print(c['case'],[(r['export'],r['hits'])for r in c['entry_observations']],flush=True)
        for r in c['actual_UD_by_phase']:
            if not r['diagnostic_benchmark']:print(hex(r['RVA']),r['phase'],r['UD_vector_requests'],'actual #UD requests',flush=True)

if __name__=='__main__':main()
