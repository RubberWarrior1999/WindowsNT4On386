"""All factorial cells and residuals, without deleting or correcting outliers."""
from v50_common import *
from analyze_timing_v49 import describe
from collections import defaultdict


def main():
    groups = read(PREV/'noise-attribution-analysis.json')['groups']
    factors = []
    for pair in range(3):
        for n in [64, 256, 1024]:
            for priority in [0,1]:
                for times in [0,1]:
                    for epoch in [0,1]:
                        rows = [r for r in groups if (r['pair'],r['n'],r['priority'],r['GetThreadTimes'],r['epoch']) == (pair,n,priority,times,epoch)]
                        assert len(rows) == 12
                        factors.append(dict(pair=pair, n=n, priority=priority, GetThreadTimes=times, epoch=epoch,
                             raw=describe([r['raw_difference'] for r in rows]),
                             absolute_raw=describe([abs(r['raw_difference']) for r in rows]),
                             diagnostic_residue=describe([r['remaining_after_other_user_origin'] for r in rows]),
                             absolute_diagnostic_residue=describe([abs(r['remaining_after_other_user_origin']) for r in rows]),
                             IRQ_delivery_count=sum(r['IRQ_deliveries'] for r in rows),
                             PCR_publication_changes=sum(r['PCR_changes'] for r in rows)))
    cohorts = read(PREV/'factorial-timing-analysis.json')['cohorts']
    rows = cohorts[0]['rows']
    by_id = {r['id']:r for r in rows}
    peaks = sorted((g for g in groups if g['pair'] != 0), key=lambda g:abs(g['raw_difference']), reverse=True)[:32]
    detailed = []
    for group in peaks:
        members = [by_id[i] for i in group['ids']]
        # Diagnostic partitions remain inclusive dispatch-origin bins.
        # No bin is subtracted from the accepted performance measurement.
        partitions = []
        for index in range(6):
            arms = [[r['ledger']['bins'][index]/r['n'] for r in members if r['variant']==arm] for arm in [0,1]]
            partitions.append(sum(arms[0])/len(arms[0])-sum(arms[1])/len(arms[1]))
        detailed.append(dict(**group, dispatch_origin_bin_differences=partitions,
            rows=[dict(id=r['id'],elapsed_cycles_per_call=r['cycles_per_call'],CPU_100ns=r['CPU_100ns'],
                       tick_ms=r['tick_ms'],ledger=r['ledger']) for r in members]))
    source_methods = []
    for rel in ['xp386-port/scheduler_ledger_v56.py', 'xp386-port/clock_join_v56.py',
                '486-optimization-lab/execution_ledger_contract_r11.py',
                '486-optimization-lab/report_contracts_r11_v7.py']:
        source = ROOT.parent/rel
        snapshot = OUT/'methods'/source.name
        put(snapshot, source.read_bytes())
        source_methods.append(dict(path=str(source),sha256=sha(snapshot),snapshot=str(snapshot)))
    emit('factorial-statistics.json', dict(passed=True, input_sha256=sha(PREV/'noise-attribution-analysis.json'),
         groups=len(groups), factor_cells=factors, largest_AA_groups=detailed,
         all_outliers_retained=True, groups_removed=0, accepted_corrected_times=[],
         percentiles='linear interpolation; p05,p25,p50,p75,p95,p99',
         IQR_and_MAD=True, prior_system_state_controlled=False, epochs_are_not_independent_replicates=True,
         exact_one_cycle_gate_passed=False, exclusive_IRQ_DPC_or_switch_durations_certified=False,
         Windows_CPU_100ns_quantization_not_removed=True, sources=source_methods))
    target = peaks[0]
    residue = max((g for g in groups if g['pair'] != 0), key=lambda g:abs(g['remaining_after_other_user_origin']))
    print('v50 factorial:',len(factors),'cells;',len(groups),'groups; no discarded outliers')
    print('Largest AA',target['ids'],target['raw_difference'],'diagnostic residue',target['remaining_after_other_user_origin'])
    print('Largest residual',residue['ids'],residue['remaining_after_other_user_origin'])


if __name__ == '__main__':
    main()
