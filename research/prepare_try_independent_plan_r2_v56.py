from v56_common import *

def main():
    assert read(OUT/'cpu-followups-resource-wait.json')['state']=='COMPLETED'
    d=read(OUT/'sync-desktop386-r2-analysis.json');m=read(OUT/'sync-desktop386-r2-result.json');integrity=read(OUT/'post-sync-profile-integrity.json')
    failed={k for k,v in d['functional_checks'].items()if not v}
    assert failed=={'no_errors','paint_observed','runtime_completed'}and not d['functional_pass']
    j=struct.unpack('<2048I',(OUT/'sync-desktop386-r2/V56S2.BIN').read_bytes());assert j[1]==1 and j[16]==0 and j[17]>0
    assert m['diagnostic_completed']and all(int(v,16)==0 for v in m['bugcheck'])
    assert len(integrity['modules'])==4 and all(v['unchanged']for v in integrity['modules'])
    p=read(OUT/'Try-profile-predeclared.json');p.pop('run_only_after_original_two_job_coordinator_terminal_and_r2_OS_functional_success')
    p.update(revision=2,parent_unexecuted_plan_sha256=sha(OUT/'Try-profile-predeclared.json'),
        original_plan_full_success_precondition_not_met_and_not_silently_ignored=True,
        prior_global_desktop_profile_remains_failed=True,
        prior_false_checks=sorted(failed),prior_single_failure='No successful BeginPaint recorded; timer15; all synchronization/raw API checks pass',
        new_independent_scope='New96 TryEnter calls only; no repeat of accepted Enter/Leave/stress/raw API or desktop campaign',
        run_prerequisites=['Original two-job coordinator terminal','Closed reconstructible latest delta','Four guest modules and protected references unchanged','All prior synchronization/raw API subgroup checks pass','No bugcheck; completed own diagnostic with paint-only recorded error','Shared resource/lock/deadline/budget checks'],
        no_retrospective_change_to_full_profile_result_or_integration_gates=True,
        independence_justification='Project/user instruction keeps synchronization, graphics, mathematical and other legitimate investigations independent; a paint failure is retained while new Try route measurements proceed on unchanged reference')
    emit('Try-profile-predeclared-r2.json',p)
    old=read(OUT/'Try-profile-binding.json');old.update(protocol_sha256=sha(OUT/'Try-profile-predeclared-r2.json'),
        independence_evidence_sha256=sha(OUT/'post-sync-profile-integrity.json'),prior_global_profile_pass=False)
    emit('Try-profile-binding-r2.json',old)
    s=(ROOT/'analyze_try_profile_v56.py').read_text().replace("'Try-profile-binding.json'","'Try-profile-binding-r2.json'").replace("'Try-profile-predeclared.json'","'Try-profile-predeclared-r2.json'")
    put(ROOT/'analyze_try_profile_r2_v56.py',s.encode())
    print('Unexecuted Try plan r2 sealed: independent synchronization study; original desktop failure and integration gates retained',flush=True)

if __name__=='__main__':main()
