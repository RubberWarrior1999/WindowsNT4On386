from v51_common import *

def main():
    formal=read(OUT/'GDI-independent-register-proof-r2.json');function=read(OUT/'GDI-PolyTextOutW-function-contract.json')
    api=read(OUT/'GDI-contract386-r2-functional-analysis.json');debug=read(OUT/'GDI-actual-debug386-r1-actual-debug-analysis.json')
    assert formal['passed']and function['final_all_GPR_and_six_flags_match']
    assert api['complete']and len(api['PolyTextOutW_cases'])==8 and len(api['exception_pairs'])==4
    assert all(r['return_error_hash_match']for r in api['PolyTextOutW_cases'])
    assert all(not r['raw_record_differences']for r in api['exception_pairs'])
    assert debug['actual_private_DLL_function_debugger_passed']
    names=['GDI-independent-register-proof-r2.json','GDI-PolyTextOutW-function-contract.json','GDI-contract386-r2-functional-analysis.json','GDI-actual-debug386-r1-actual-debug-analysis.json','GDI-target-reference-audit.json']
    emit('GDI-admission-decision.json',dict(decision='PENDING_SYSTEM_REFERENCE_AND_OBSERVER_CLOSURE',
        local_normal_function_contract='ADMIT_SCOPED_NORMAL_RELATION',
        local_functional_API_pixel_and_fault_cases='PASSED_OBSERVED_CASES',
        actual_modified_component_debugger='PASSED',
        source_module='gdi32.dll',export='PolyTextOutW',entry_RVA=0x16d05,window=[0x16d32,0x16d3d],
        original='8bc76bc0288bd603c63bf0',replacement='8d04bf8bd68d44c6003bf0',
        bytes_each=11,reachable_source_function_instructions=93,
        normal_pairs=8,controlled_fault_or_readonly_pairs=4,actual_debugger_calls=8,actual_debugger_steps=36,
        earlier_TF_fixture_failures_retained=True,corrected_TF_rearming_is_only_in_own_diagnostic=True,
        unresolved=['Whole-module indirect entries not proved disjoint from changed instruction boundaries',
            'Code reads, copies and generated-code consumers not closed by static zero counts',
            'Scope of other asynchronous/code-context observers must follow the existing Performance contract',
            'No new qualified whole-API performance or integrated stability campaign'],
        old_new_raw_async_context_identity_not_inferred_from_endpoint_proof=True,
        no_new_instruction_boundary_identity_requirement_invented=True,
        canonical_system_GDI_replaced=False,system_admitted=False,bytes_integrated=0,
        one_hour_patched_system_stability_claim=False,
        sources=[dict(path=n,sha256=sha(OUT/n))for n in names]))
    print('GDI: scoped normal relation, API/pixels/faults and actual debugger passed; system admission pending reference/observer closure',flush=True)

if __name__=='__main__':main()
