from v53_common import *
from build_guest_v53 import build
def main():
    source=ROOT/'DDRAW_debug_v53.c';record=build(source,OUT/'DDRAW-debug-lab-r1');emit('DDRAW-debug-build.json',record)
    provider=REF/'consumer-images/ddraw.dll';assert sha(provider)=='3cf115b2a71ef27eee91c0d8cee1407d240a26b0494cd07c2fcedcf75059d1e5'
    emit('DDRAW-component-files.json',[dict(source=str(provider),sha256=sha(provider),guest='/WINNT/SYSTEM32/D53REF.DLL')])
    emit('DDRAW-debug-predeclared.json',dict(obligations=['Actual +3/+5 debug and flags on the modified function','Actual surface-buffer memory provenance and held references','Controlled data-fault retry without changing general SEH','Pixel oracle at three observed operand sizes'],
      source_sha256=sha(source),same_private_module_address=True,canonical_DDRAW_not_replaced=True,
      module_alias='D53REF.DLL',window=[0x1b17c,0x1b181],old='6bc00303f2',new='8d044003f2',
      normal_pairs=3,widths=[17,41,65],expected_window_operands=[14,38,62],expected_breakpoints=6,expected_single_steps=12,
      fault_cases=['NOACCESS retry','GUARD retry'],faults_only_on_separate_owned_committed_allocation=True,
      fault_fixture_not_a_proof_of_all_legitimate_lifetime_failures=True,
      original_IMUL_intermediate_flags_check_only_CF_OF=True,new_LEA_preserves_all_flags=True,
      full_GPR_and_six_flag_endpoint_comparison=True,code_ownership_must_be_attested_by_real_Blt_method_and_window_breakpoint=True,
      no_performance_claim=True,current_profile_unchanged=True))
    print('DDRAW real debug/provenance/fault fixture prepared',flush=True)
if __name__=='__main__':main()
