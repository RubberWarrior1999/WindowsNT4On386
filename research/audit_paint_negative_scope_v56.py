"""Static meaning of the failed paint metric; no diagnosis by nonexecution."""
from v56_common import *


def main():
    source=ROOT/'sync_desktop_r2_v56.c';plan=read(OUT/'sync-profile-predeclared-r2.json');assert sha(source)==plan['source_sha256']
    raw=source.read_text();assert 'if(dc){GetClientRect'in raw and 'EndPaint(w,&ps);Paints++;}'in raw
    r=read(OUT/'sync-desktop386-r2-analysis.json');assert not r['functional_pass']and not r['functional_checks']['paint_observed']
    status=read(OUT/'final-followups-resource-wait.json');assert status['state']=='NOT_STARTED_RESOURCE_WINDOW_CLOSED'and status['job']=='paint-diagnostic386-r1'
    assert not(OUT/'paint-diagnostic386-r1-result.json').exists()
    emit('paint-negative-static-scope.json',dict(source_sha256=sha(source),failed_profile_sha256=sha(OUT/'sync-desktop386-r2-analysis.json'),
        observed_Paints=0,observed_Timers=15,observed_total_errors=1,
        counter_increment_requires_WM_PAINT_branch_and_nonnull_BeginPaint_HDC=True,
        zero_Paints_does_not_distinguish_no_WM_PAINT_from_null_BeginPaint_HDC=True,
        source_does_not_record_BeginPaint_return_LastError_clip_or_WM_PAINT_entry=True,
        successful_timer_does_not_prove_rendering_or_pixel_correctness=True,
        root_cause_not_identified=True,original_functional_failure_preserved=True,
        diagnostic_plan_sha256=sha(OUT/'paint-diagnostic-predeclared-r3.json'),diagnostic_not_executed_due_resource_window=True,
        prepared_diagnostic_is_not_positive_or_negative_CPU_API_evidence=True,
        no_accepted_subbank_replay_no_VM_or_OS_patch=True))
    print('Paint negative scope recorded:counter after nonnullBeginPaint; delivery vsDC not distinguishable; r3 never executed, failure unchanged',flush=True)


if __name__=='__main__':main()
