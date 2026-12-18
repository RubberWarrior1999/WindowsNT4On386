"""Publish acceptance rules before looking at any v51 measurements."""
from v51_common import *
def main():
    emit('AddRef-timing-predeclared.json',dict(
        decision='Does the large AddRef component saving survive matched-address A/A controlled measurement?',
        scope='Private source-equivalent consumer component, not real SHELL32 ownership or global NT4 speed',
        source_sha256=sha(ROOT/'AddRef_timing_v51.c'),
        same_address=0x62000000,same_compiled_caller=True,alignment_identical=True,
        lengths=[64,256,1024,4096],pairs=['AB','AA-original','AA-native'],orders=['ABBA','BAAB'],
        epochs=['normal priority','high priority'],groups_per_cell=8,records=1536,
        warmup_calls_per_sample=32,all_checks_outside_timed_loop=True,
        all_outliers_retained=True,independent_boots_required=2,
        capture_policies=['periodic full-RAM captures','tiny marker polling; no full-RAM capture after READY until DONE'],
        primary_lengths=[1024,4096],
        acceptance=dict(each_boot_and_primary_length_median_saving_cycles_at_least=500,
            empirical_95_percent_bootstrap_median_lower_bound_at_least=500,
            raw_group_positive_fraction_at_least=0.90,
            AA_absolute_group_difference_p95_less_than_half_AB_median=True,
            functional_errors_allowed=0,missing_records_allowed=0),
        bootstrap_draws=20000,bootstrap_seed=5101,
        bootstrap_is_empirical_not_a_proof_of_independent_scheduler_samples=True,
        one_cycle_gate_unchanged_for_small_effect_research=True,
        measured_unit='86Box Am386-DX40 model cycles derived from PIT QPC, not physical CPU cycles',
        integration_admission_not_implied_by_performance_pass=True))
    print('Timing protocol published before v51 measurements',flush=True)
if __name__=='__main__':main()
