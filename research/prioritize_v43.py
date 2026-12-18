"""Measured opportunity ranking, never a performance or integration certificate."""
from v43_common import *

def main():
    a=read(OUT/'Windows-analysis.json');rows=[]
    for run in a['results']:
        if run['status']!='QUALIFIED_NEW_EXPERIMENT' or run['CPU']!='am386-dx40':continue
        for item in read(OUT/'SSA-consumer-candidates.json')['rows']:
            if item['status']!='PROJECTED_VALUE_FLAG_CANDIDATE':continue
            observed=[r for r in run['profile']['rows'] if r['module']==item['module'] and r['rva']==item['rva'] and not r['benchmark_diagnostic'] and r['eligible_incompatibility_profile']]
            rows.append(dict(case=run['case'],CPU=run['CPU'],module=item['module'],rva=item['rva'],rva_hex=hex(item['rva']),old=item['window_old'],new=item['window_new'],bytes_saved=0,
                observed_UD=sum(x['UD'] for x in observed),observed_inclusive_resume_ticks=sum(x['inclusive_return_ticks'] for x in observed),
                measured_native_site_cycles_saved=None,real_OS_speedup_measured=False,complexity='one native locked DWORD operation; dead EAX and conditional CF contract',
                pending=['indirect and external code readers','all-path code reachability','fault context composition and recovery','COW/permissions/exceptions in Windows','functional and stability validation'],promoted=False,
                contract_group='local dead-EAX, same address/size, ordinary RAM, Ring3; pending exception and observer closure'))
        for item in read(OUT/'heap-consumer-proof.json')['rows']:
            observed=[r for r in run['profile']['rows'] if r['module']=='ntdll.dll' and r['rva']==item['atomic_rva'] and not r['benchmark_diagnostic']]
            rows.append(dict(case=run['case'],CPU=run['CPU'],module='ntdll.dll',rva=item['atomic_rva'],rva_hex=hex(item['atomic_rva']),function=item['native_function'],bytes_saved=None,
                observed_UD=sum(x['UD'] for x in observed),observed_inclusive_resume_ticks=sum(x['inclusive_return_ticks'] for x in observed),
                measured_native_site_cycles_saved=None,real_OS_speedup_measured=False,complexity='interprocedural AL return projection; not a global exported ABI certificate',
                pending=['other direct/import/export consumers','full caller and exception state contracts','recovery, COW and concurrency validation','reference closure'],promoted=False,contract_group='known HeapLock/HeapUnlock caller projection only'))
    rows.sort(key=lambda r:r['observed_inclusive_resume_ticks'],reverse=True)
    # An inclusive fault span is not a saved-cycle estimate. Do not feed it into
    # an integer selector as if it were a certified objective coefficient.
    pit=[]
    for run in a['results']:
        if run['status']!='QUALIFIED_NEW_EXPERIMENT':continue
        for p in run['PIT']['rows']:
            pit.append(dict(case=run['case'],CPU=run['CPU'],comparison=p['case'],old_cycles=p['old_cycles'],new_cycles=p['new_cycles'],cycles_saved=p['cycles_saved'],separation=p['separation'],contract='full benchmark function with stated discarded outputs; not a per-site substitution contract'))
    emit('priority-and-Pareto.json',dict(opportunities=rows,measured_benchmark_comparisons=pit,
        integrated_alternatives=0,certified_space=0,integer_selector_approved_inputs=0,
        Pareto_status='PARTIAL: five-profile instruction/benchmark measurements available; per-site saved cycles and memory/reference contracts pending; do not compare unlike contracts',
        avoid_dominance_across=['CPU','image hash','privilege/mode','memory and exception contract','live outputs','admission and reachability'],
        priority_metric='observed inclusive resume span, diagnostic benchmark excluded; scheduling spans can overlap and are not exclusive saved CPU cycles',
        Win95_baseline='NOT_MEASURED',global_NT4_vs_Win95_speedup='NOT_MEASURED',experimental_integration_blocked_by_contracts=True))
    print('Prioritized',len(rows),'case-specific opportunities; 0 integration-certified coefficients',flush=True)

if __name__=='__main__':main()
