"""Conditional ordinary instrumentation recovery; never replay accepted controls."""
from v57_common import *
from build_guest_v57 import build


def main():
    assert read(OUT/'prefix-TF-resource-wait.json')['state']=='COMPLETED'
    result=read(OUT/'prefix-TF386-r1-analysis.json');normal=[r for r in result['cases']if not r['debug']];debug=[r for r in result['cases']if r['debug']]
    assert len(normal)==len(debug)==8 and all(r['passed']for r in normal)
    assert all(r['event_count']==1 and r['PC_trace']==[0]and not r['passed']for r in debug),'Investigate any different failure before recovery'
    b=build(ROOT/'prefix_TF_NT4_rearm_v57.c',OUT/'prefix-TF-NT4-lab-r3');emit('prefix-TF-NT4-rearm-build.json',b)
    plan=read(OUT/'prefix-TF-NT4-predeclared.json');plan.update(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        case_count=8,debug_case_count=8,normal_control_count=0,journal='V57TF3.BIN',
        prior_normal_control_analysis_sha256=sha(OUT/'prefix-TF386-r1-analysis.json'),prior_normal_controls_not_replayed=True,
        recovery='Explicitly rearmTF on each handled step because original NT4 #DB entry clears savedTF before dispatch',
        arrived_context_TF_is_NT4_cleared_zero_rearmed_only_for_next_step=True,
        arrived_and_resumed_FLAGS_recorded_separately_case_fields61_62_63=True,
        expected_PC_trace_and_register_final_state_criteria_unchanged=True,
        original_failed_instrumentation_and_predicted_obligation_retained=True,
        no_kernel_candidate_or_native_NT4_handler_modified=True)
    emit('prefix-TF-NT4-rearm-predeclared.json',plan)
    print('Rearm bank built:8debug-only cases, prior8normal controls reused by hash; no original NT4 handler or candidate bytes changed',flush=True)


if __name__=='__main__':main()
