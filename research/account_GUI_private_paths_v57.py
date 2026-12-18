from v57_common import *


def main():
    path=OUT/'paint-regression386-r1/route-aggregates.json';r=read(path)
    def count(target,phase=None):return sum(x['attempts']for x in r['buckets']if x['target']==target and(phase is None or x['phase']==phase))
    rows=[]
    for phase in [0,32,33,34,35]:
        row=dict(phase=phase,staged_service_entry=count(156,phase),original_public_QSI_frontier=count(162,phase),
            private_PFN_window=count(186,phase),private_commit_read=count(157,phase),
            private_success_store=count(158,phase),private_mismatch_arm=count(159,phase),private_return=count(160,phase),
            fallback_entry=count(161,phase))
        assert row['staged_service_entry']==row['original_public_QSI_frontier']+row['private_PFN_window']
        assert row['private_PFN_window']==row['private_commit_read']==row['private_success_store']==row['private_return']
        assert row['private_mismatch_arm']==row['fallback_entry']==0
        rows.append(row)
    oldpriority=OUT/'research-priority-ledger.json';gui=OUT/'GUI-active-route-frequency.json'
    emit('GUI-private-CAS-path-accounting.json',dict(time_UTC=utcnow(),source_sha256=sha(path),rows=rows,
        total_staged_service_entries=count(156),total_original_public_QSI_frontiers=count(162),total_private_window_entries=count(186),
        exact_count_partition_not_a_per_call_join_or_provider_certificate=True,
        private_window_saving_not_credited_to_public_native_service=True,
        entry_commit_return_frontiers_not_summed=True,no_new_CPU_OS_or_query_replay=True))
    emit('research-priority-GUI-update.json',dict(time_UTC=utcnow(),prior_priority_sha256=sha(oldpriority),GUI_frequency_sha256=sha(gui),
        domain='Three completed own GUI cycles in paint-regression386-r1; all VM threads during labelled intervals',
        observed_transform_opportunities=[dict(candidate='PrepareWrite zero23',entries=9749,per_call_warm_fixture_saving_cycles_approx51=True,
            priority='Close active domain and real necessary consumers; top measured same-size opportunity'),
            dict(candidate='AddLarge POP43',entries=0,priority='Continue already qualified whole-function measurement; no benefit assigned to these GUI intervals'),
            dict(candidate='Private PFN same-size346',entries=0,priority='New measurement pending; no benefit assigned to these GUI intervals')],
        outside_three_GUI_cycles=dict(staged_service_entries=count(156),public_native_QSI=count(162),private_window=count(186),AddLarge=count(1)),
        available_bypassed_scalar_prefixes_have_zero_entries_here=True,
        no_global_workload_claim_no_other_cohorts_summed=True,
        currently_admitted_transform_set=[],current_integrated_solution=[],actual_integrated_gain_not_measured=True))
    print('Closed GUI private service partition:',count(156),'=',count(162),'public +',count(186),'private; no counts doubled',flush=True)


if __name__=='__main__':main()
