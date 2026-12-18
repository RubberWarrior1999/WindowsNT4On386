"""New observation cohort with an independent owner schema and immutable legacy fields."""
from v58_common import *

def main():
    assert resumption_verified()and read(OUT/'MDL-owner/key-qualification.json')['passed']and read(OUT/'MDL-owner/key-coherent-gate-supplement.json')['passed']
    budget(12_000_000);source=ROOT/'run_guest_v58.py';runtime=source.read_text()
    a="choices=['v49','v50','v55']";assert runtime.count(a)==1;runtime=runtime.replace(a,"choices=['v49','v50','v55','owner58']")
    a="exe = ROOT/'performance-v55/aggregate-observer-r2/86Box.exe' if args.observer=='v55' else";assert runtime.count(a)==1
    runtime=runtime.replace(a,"exe = OUT/'MDL-owner/observer-r1/86Box.exe' if args.observer=='owner58' else ROOT/'performance-v55/aggregate-observer-r2/86Box.exe' if args.observer=='v55' else")
    a='    args = parser.parse_args()';assert runtime.count(a)==1
    runtime=runtime.replace(a,a+"\n    if args.observer=='owner58':\n        assert read(OUT/'MDL-owner/native-qualification.json')['passed'], 'New owner observer needs its own native gates/twin before WORK preparation'\n        assert sha(OUT/'MDL-owner/observer-r1/86Box.exe')==read(OUT/'MDL-owner/native-qualification.json')['new_observer_sha256']\n        assert read(OUT/'MDL-owner/build-input-stability.json')['passed']")
    a="if args.observer=='v55':";assert runtime.count(a)==1;runtime=runtime.replace(a,"if args.observer in ['v55','owner58']:")
    a="assert sha(exe)==read(ROOT/'performance-v55/aggregate-ROM-r2-qualification.json')['qualified_exe_sha256']";assert runtime.count(a)==1
    runtime=runtime.replace(a,"assert sha(exe)==(read(OUT/'MDL-owner/native-qualification.json')['new_observer_sha256']if args.observer=='owner58'else read(ROOT/'performance-v55/aggregate-ROM-r2-qualification.json')['qualified_exe_sha256'])")
    compile(runtime,'run_guest_owner_v58.py','exec');put(ROOT/'run_guest_owner_v58.py',runtime.encode())
    old_source=ROOT/'analyze_MDL_generation_v57.py';old=old_source.read_text();cut=old.index('\ndef main(name):');pure=old[:cut]
    pure=pure.replace('from v57_common import *','from v58_common import *\nfrom MDL_owner_key_v58 import owner_key')
    a="identity=tuple(event['identity'])\n        if not identity[-1]or not identity[0]:bad_identity+=1;return None";assert pure.count(a)==1
    pure=pure.replace(a,"identity,reason=owner_key(event)\n        if identity is None:bad_identity+=1;return None")
    a="frame=dict(entry_tsc=e['tsc'],phase=phase,identity=list(identity),";assert pure.count(a)==2
    pure=pure.replace(a,"frame=dict(execution_context=dict(CR3=e['dir'],APC_process=e['owner_identity58']['APC_process'],APC_PID=e['owner_identity58']['APC_PID']),entry_tsc=e['tsc'],phase=phase,identity=list(identity),")
    compile(pure,'MDL_owner_parser_v58.py','exec');put(ROOT/'MDL_owner_parser_v58.py',pure.encode())
    core='from v58_common import *\nfrom MDL_owner_parser_v58 import correlate_trace\n'+old[cut:]
    core=core.replace("OUT/'MDL-generation-predeclared.json'","OUT/'MDL-owner/predeclared.json'")
    a="read(OUT/'aggregate-ROM-r2-qualification.json')['qualified_exe_sha256']";assert core.count(a)==1
    core=core.replace(a,"read(OUT/'MDL-owner/native-qualification.json')['new_observer_sha256']")
    compile(core,'analyze_MDL_owner_core_v58.py','exec');put(ROOT/'analyze_MDL_owner_core_v58.py',core.encode())
    old_plan=PARENT/'MDL-generation-predeclared.json';plan=read(old_plan);old_lab=PARENT/'MDL-generation-lab-r1/U43LAB.EXE'
    assert sha(old_lab)==plan['exe_sha256']and read(PARENT/'MDL-generation386-r1-analysis.json')['functional_workload_pass']
    put(OUT/'MDL-owner-lab-r1/U43LAB.EXE',old_lab.read_bytes());put(OUT/'MDL-owner/targets.txt',(PARENT/'MDL/generation-targets.txt').read_bytes())
    plan.update(time_UTC=utcnow(),source_plan_sha256=sha(old_plan),new_observation_hypothesis='Measure legacy failure stages and independently validated owning-process identity on the same new events; keep APC execution process separate.',
        old_workload_and_functional_control_sha256=sha(PARENT/'MDL-generation386-r1-analysis.json'),old_workload_exe_reused_without_rebuild=True,
        new_cohort_not_old_trace_reclassification=True,identity_schema='NT4-owner-58',native_owner_observer_qualification_required=True,
        owner_key_sha256=sha(ROOT/'MDL_owner_key_v58.py'),owner_parser_sha256=sha(ROOT/'MDL_owner_parser_v58.py'),
        old_parser_source_sha256=sha(old_source),runtime_source_sha256=sha(ROOT/'run_guest_owner_v58.py'),
        new_parser_changes_only='Separate validated identity key plus per-invocation APC/CR3 metadata; matching/reuse/censor/provider logic kept byte-identical.',
        strict_type_birth_CID_TEB_and_APC_guards_retained=True,ambiguity_and_qualified_schema_conflicts_censored=True,
        object_lifetime_timestamp_uniqueness_and_provider_linearization_not_universally_certified=True,no_performance_or_kernel_optimization_claim=True)
    emit('MDL-owner/predeclared.json',plan)
    emit('MDL-owner/runtime-parser-provenance.json',dict(time_UTC=utcnow(),source_runtime_sha256=sha(source),new_runtime_sha256=sha(ROOT/'run_guest_owner_v58.py'),
        source_parser_sha256=sha(old_source),new_pure_parser_sha256=sha(ROOT/'MDL_owner_parser_v58.py'),new_core_analyzer_sha256=sha(ROOT/'analyze_MDL_owner_core_v58.py'),
        no_legacy_sources_or_traces_mutated=True,one_WORK_shared_lock_before_preparation=True,no_VM_prepared_or_launched=True,
        own_native_qualification_before_any_WORK_edit=True,accepted64round_workload_is_control_for_new_observer_not_new_performance_measurement=True))
    print('New owner observation/runtime/parser prepared; original64round workload reused for new identity hypothesis, native qualification still gates use',flush=True)

if __name__=='__main__':main()
