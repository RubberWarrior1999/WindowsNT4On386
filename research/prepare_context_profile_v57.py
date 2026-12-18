from v57_common import *
from build_guest_v57 import build

def main():
    b=build(ROOT/'context_profile_v57.c',OUT/'context-profile-lab-r1');emit('context-profile-build.json',b)
    source=(ROOT/'run_guest_v57.py').read_text()
    source=source.replace("choices=['v49','v50','v55'],default='v49'","choices=['v57-context'],default='v57-context'")
    source=source.replace("args = parser.parse_args()","args = parser.parse_args()\n    assert read(OUT/'context-observer-calibration/qualification.json')['passed'], 'Qualify new observer before any WORK preparation'")
    source=source.replace("'NT4_V55_'))","'NT4_V55_', 'NT4_V57_'))")
    old="exe = ROOT/'performance-v55/aggregate-observer-r2/86Box.exe' if args.observer=='v55' else ROOT/'performance-v50/observer-r1/86Box.exe' if args.observer=='v50' else ROOT/'performance-v49/observer-r2/86Box.exe'"
    assert source.count(old)==1;source=source.replace(old,"exe = OUT/'context-observer-r1/86Box.exe'")
    begin=source.index("    if args.observer=='v55':");end=source.index('    launch = setup(exe, folder, vm)',begin)
    replacement="""    assert sha(exe)==read(OUT/'context-observer-build.json')['exe_sha256']
    os.environ['NT4_V57_CONTEXT_TRACE']=str((folder/'entry-contexts.json').resolve())
    os.environ['NT4_V57_CONTEXT_PC']='801f2c40'
    os.environ['NT4_V57_CONTEXT_FLUSH']='4096'
    os.environ['NT4_V49_TRACE']=str((folder/'phase-and-init-events.jsonl').resolve())
    if args.phase_targets:os.environ['NT4_V49_TARGETS']=str((OUT/args.phase_targets).resolve())
    else:
        put(folder/'empty-event-targets.txt',b'')
        os.environ['NT4_V49_TARGETS']=str((folder/'empty-event-targets.txt').resolve())
"""
    source=source[:begin]+replacement+source[end:];put(ROOT/'run_guest_context_v57.py',source.encode())
    emit('context-profile-predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        new_question='Observe actual NT4 current DS/ES/SS caches, source-frame relation and per-return-address dynamic entry frequency for candidate domain; reference kernel remains unchanged',
        phases={'40':'32own C-volume write/flush/read4K rounds','41':'32own NTFS-volume rounds if a mounted fixed NTFS drive exists','42':'16owned committed memory allocations/fills/frees'},
        journal='V57CTX.BIN',journal_bytes=8192,ntfs_absence_is_explicit_optional_not_success_or_failure=True,
        only_CREATE_NEW_scratch_file_and_DeleteFile_of_owned_name=True,no_existing_file_replaced=True,
        calibration_must_pass_before_WORK_preparation=True,runner_sha256=sha(ROOT/'run_guest_context_v57.py'),
        runner_parent_sha256=sha(ROOT/'run_guest_v57.py'),old_runners_deadlines_not_modified=True,
        no_accepted_functional_campaign_replay_new_instrumentation_domain_question=True,
        primary_metrics='Byte-attested helper entries grouped by phase/caller/current cached segment fields/property mask; no sum with returns or whole-call time',
        boot_phase0_tail_after_last_flush_may_be_censored=True,phase40_41_42_flush_at_phase_changes_required=True,
        no_candidate_loaded_no_API_AB_or_OS_speedup_claim=True,
        own_single_WORK_lock_verified_latest_delta_and_new_compact_checkpoint_required=True,
        latest_start_UTC=read(OUT/'paint-regression-execution-plan.json')['latest_start_UTC']))
    print('New NT4 context-profile bank/runner prepared, gated before WORK preparation on new observer qualification; no coordinator started',flush=True)

if __name__=='__main__':main()
