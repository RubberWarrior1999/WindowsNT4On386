from v51_common import *

def main():
    assert not(OUT/'active-vm.lock').exists()
    before=read(OUT/'preservation-before.json');after=read(OUT/'preservation-after.json');assert before==after
    assert after['passed']and after['protected_paths']==17003
    timing=read(OUT/'AddRef-controlled-timing.json');assert timing['saving_confirmed']and timing['total_new_samples']==3072 and all(b['primary_passed']for b in timing['boots'])
    life=read(OUT/'SHELL-real-lifecycle-analysis.json');assert life['passed']and life['real_bindings']==72 and life['concurrent_worker_AddRefs']==512
    decision=read(OUT/'admission-matrix.json');assert decision['system_optimizer_changes_integrated']==0 and decision['new_definitive_ISOs']==0
    api=read(OUT/'GDI-contract386-r2-functional-analysis.json');assert api['complete']and api['guest_errors']==8
    assert all(r['return_error_hash_match']for r in api['PolyTextOutW_cases'])and all(not r['raw_record_differences']for r in api['exception_pairs'])
    debug=read(OUT/'GDI-actual-debug386-r1-actual-debug-analysis.json');assert debug['actual_private_DLL_function_debugger_passed']
    dd=read(OUT/'DD-IME386-r1-functional-analysis.json');assert dd['all_supported_blits_functional_passed']and dd['Blt_successes']==216 and dd['checked_pixels']==164376
    profile=read(OUT/'DD-IME386-r1-combined-profile-analysis.json');assert [r['byte_attested_entry_events']for r in profile['targets']]==[64,0,12,0,0,0,0]and not profile['product_check_failures']
    game=read(OUT/'StreetChaves486-r1-compatibility-analysis.json');assert game['complete']and not game['rendered_gameplay_confirmed']and game['original_members_hashes_matched']==355
    assert read(OUT/'StreetChaves486-r1-installed-payload-audit.json')['all_original_members_byte_identical']
    smt=read(OUT/'SMT-fresh-replay.json');assert smt['passed']and smt['formulas']==30
    assert read(OUT/'three-native-contract-decisions.json')['fresh_normal_contracts']==3
    assert read(OUT/'NT4-scheduler-handoff-live-byte-binding.json')['passed']
    assert read(OUT/'storage-policy-update-r2.json')['user_explicitly_authorized_net_growth_bytes']==10_000_000_000
    names=['AddRef-controlled-timing.json','SHELL-real-lifecycle-analysis.json','AddRef-admission-decision.json',
        'GDI-admission-decision.json','GDI-contract386-r2-functional-analysis.json','GDI-actual-debug386-r1-actual-debug-analysis.json',
        'DD-IME386-r1-functional-analysis.json','DD-IME386-r1-combined-profile-analysis.json','StreetChaves486-r1-compatibility-analysis.json',
        'StreetChaves486-r1-installed-payload-audit.json','three-native-contract-decisions.json','SMT-fresh-replay.json',
        'NT4-scheduler-handoff-live-byte-binding.json','admission-matrix.json','storage-closure-analysis.json',
        'preservation-before.json','preservation-after.json','INFORME-ES.md','REPRODUCIR-ES.md']
    emit('validation.json',dict(passed=True,new_timing_samples=3072,real_bindings=72,concurrent_AddRefs=512,
        GDI_normal_API_pairs=8,GDI_controlled_protection_pairs=4,actual_GDI_debugger_steps=36,
        blits_verified=216,pixels_verified=164376,DDRAW_previously_cold_entries=12,
        SMT_formulas_replayed=30,protected_paths=17003,system_sites_admitted=0,system_changes_integrated=0,
        known_negative_fixture_and_incomplete_results_not_reclassified_as_pass=True,
        inputs=[dict(path=name,sha256=sha(OUT/name))for name in names]))
    print('v51 validation PASSED; scoped positive/negative decisions retained, zero system changes',flush=True)

if __name__=='__main__':main()
