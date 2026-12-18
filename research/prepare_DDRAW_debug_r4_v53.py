from v53_common import *
from build_guest_v53 import build
def main():
    parent=ROOT/'DDRAW_debug_r3_v53.c';text=parent.read_text(encoding='utf-8');a='create(DDCREATE_EMULATIONONLY,&dd,0)'
    assert text.count(a)==1;text=text.replace(a,'create((GUID*)(UINT_PTR)DDCREATE_EMULATIONONLY,&dd,0)')
    target=ROOT/'DDRAW_debug_r4_v53.c';put(target,text.encode());emit('DDRAW-debug-r4-build.json',build(target,OUT/'DDRAW-debug-lab-r4'))
    header=ROOT.parent/'86box-ezra-local/deps/ucrt64/include/ddraw.h'
    emit('DDRAW-debug-r2-classification.json',dict(completed=True,canonical_native_factory_succeeded=True,arithmetic_candidate_executed=False,
      reason='Provider 1 is DDCREATE_HARDWAREONLY. All three 24-bpp surfaces returned DDERR_INVALIDPIXELFORMAT (0x88760091), as already observed in the v51 journal.',
      corrected_provider='SDK DDCREATE_EMULATIONONLY, value 2',all_raw_outputs_preserved=True,SDK_header_sha256=sha(header),
      runtime_sha256=sha(OUT/'DDRAW-debug386-r2-result.json')))
    emit('DDRAW-debug-r3-build-classification.json',dict(guest_run_started=False,reason='The SDK constant is an integer selector; the function prototype requires the documented GUID pointer cast. The compile error was preserved.',
      failed_source_sha256=sha(parent),failed_compile_log_sha256=sha(OUT/'DDRAW-debug-lab-r3/compile.txt'),corrected_source_sha256=sha(target),scientific_results_changed=False))
    emit('DDRAW-debug-r4-predeclared.json',dict(source_sha256=sha(target),provider='DDCREATE_EMULATIONONLY',provider_value=2,
      SDK_header_sha256=sha(header),same_native_debug_provenance_and_retry_protocol=True,
      module='DDRAW.DLL, canonical name in the diagnostic process',on_disk_DDRAW_original=True,
      temporary_code_changes_only_in_own_process_private_mapping=True,original_bytes_restored_at_end=True,
      profile='Authorized separate Performance-R53',system_admission_not_implied=True))
    print('Typed emulation-only provider fixture built; all earlier negatives retained',flush=True)
if __name__=='__main__':main()
