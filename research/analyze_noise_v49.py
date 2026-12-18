from v49_common import *
from analyze_timing_v49 import describe
import statistics as st
from collections import defaultdict
def main():
    a=read(OUT/'factorial-timing-analysis.json')['cohorts'][0];groups=defaultdict(list)
    for r in a['rows']:groups[tuple(r[k]for k in ['op','pair','n','order','priority','GetThreadTimes','epoch'])].append(r)
    out=[]
    for key,rows in groups.items():
        rows.sort(key=lambda r:r['block'])
        for n in range(0,8,4):
            block=rows[n:n+4]
            def difference(fn):return st.mean(fn(r)for r in block if r['variant']==0)-st.mean(fn(r)for r in block if r['variant']==1)
            raw=difference(lambda r:r['cycles_per_call']);other=difference(lambda r:r['ledger']['bins'][1]/r['n'])
            out.append(dict(op=key[0],pair=key[1],n=key[2],order=key[3],priority=key[4],GetThreadTimes=key[5],epoch=key[6],ids=[r['id']for r in block],raw_difference=raw,other_user_origin_difference=other,remaining_after_other_user_origin=raw-other,
                other_user_origin_total=sum(r['ledger']['bins'][1]for r in block),IRQ_deliveries=sum(r['ledger']['IRQ_deliveries']for r in block),PCR_changes=sum(r['ledger']['PCR_changes']for r in block)))
    comparisons=[]
    for epoch in [0,1]:
        for priority in [0,1]:
            for times in [0,1]:
                rows=[r for r in out if r['pair']in[1,2]and(r['epoch'],r['priority'],r['GetThreadTimes'])==(epoch,priority,times)]
                comparisons.append(dict(epoch=epoch,priority=priority,GetThreadTimes=times,raw_absolute=describe([abs(r['raw_difference'])for r in rows]),remaining_absolute=describe([abs(r['remaining_after_other_user_origin'])for r in rows])))
    peaks=sorted((r for r in out if r['pair']in[1,2]),key=lambda r:abs(r['raw_difference']),reverse=True)[:24]
    emit('noise-attribution-analysis.json',dict(groups=out,factor_comparisons=comparisons,largest_AA_groups=peaks,
        no_groups_discarded=True,subtraction_is_diagnostic_not_target_exclusive_time=True,
        dispatch_origin_slices_include_following_exception_or_IRQ_delivery=True,
        IRQ_DPC_service_execution_not_separately_certified=True,PCR_publication_not_exact_switch_boundary=True,
        normal_high_and_GetThreadTimes_factors_separated=True,epoch_order_balanced_but_system_state_not_equal=True,
        instrumentation_on_off_journal_identity=True,physical_hardware_or_statistical_independence_claimed=False))
    print('Largest AA',[(r['ids'],round(r['raw_difference'],2),round(r['other_user_origin_difference'],2),round(r['remaining_after_other_user_origin'],2))for r in peaks[:8]],flush=True)
    print('Factors',[(r['epoch'],r['priority'],r['GetThreadTimes'],round(r['raw_absolute']['max'],2),round(r['remaining_absolute']['max'],2))for r in comparisons],flush=True)
if __name__=='__main__':main()
