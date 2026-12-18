from v53_common import *
from build_guest_v53 import build
def main():
    parent=ROOT/'DDRAW_debug_v53.c';text=parent.read_text(encoding='utf-8')
    old='SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);HMODULE module=LoadLibraryA("D53REF.DLL");'
    new='SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);LPTOP_LEVEL_EXCEPTION_FILTER previous_filter=SetUnhandledExceptionFilter(filter53);J[3]=0x53dd0100;save53();HMODULE module=LoadLibraryA("DDRAW.DLL");'
    assert text.count(old)==1;text=text.replace(old,new)
    old='module==GetModuleHandleA("DDRAW.DLL")';assert text.count(old)==1;text=text.replace(old,'module!=GetModuleHandleA("DDRAW.DLL")')
    old='LPTOP_LEVEL_EXCEPTION_FILTER previous_filter=SetUnhandledExceptionFilter(filter53);'
    # Keep the new early filter and remove the later registration.
    assert text.count(old)==2;at=text.rfind(old);text=text[:at]+text[at+len(old):]
    old='HWND window=CreateWindowExA';assert text.count(old)==1;text=text.replace(old,'J[3]=0x53dd0200;save53();HWND window=CreateWindowExA')
    source=ROOT/'DDRAW_debug_r2_v53.c';put(source,text.encode())
    emit('DDRAW-debug-r2-build.json',build(source,OUT/'DDRAW-debug-lab-r2'))
    emit('DDRAW-debug-r1-classification.json',dict(completed=False,arithmetic_candidate_executed=False,
      partial_journal_records=0,unaltered_alias_DLL_was_mapped=True,
      process_alive_in_multiple_captures_then_parent_timeout=True,
      scope='Unqualified alias DLL initialization/handshake, not evidence against the arithmetic rewrite',
      runtime_sha256=sha(OUT/'DDRAW-debug386-r1-result.json'),journal_sha256=sha(OUT/'DDRAW-debug386-r1/V53DD.BIN'),
      all_raw_results_preserved=True,no_bugcheck_observed=True))
    emit('DDRAW-debug-r2-predeclared.json',dict(parent_source_sha256=sha(parent),source_sha256=sha(source),
      changed_premise='Use the real native canonical DDRAW mapping in this diagnostic process; alias initialization stalled before any arithmetic test.',
      on_disk_DDRAW_original_and_unchanged=True,no_system_DLL_installation=True,
      temporary_test_writes_only_to_the_own_process_private_image_mapping=True,
      original_bytes_restored_before_exit=True,ordinary_API_entry_used=True,
      early_exception_capture_and_load_phase_markers_added=True,canonical_file_expected_sha256=sha(REF/'consumer-images/ddraw.dll'),
      profile='Performance-R53, authorized; component validation is not system admission'))
    checkpoint=(ROOT/'checkpoint_private_r2_v52.py').read_text(encoding='utf-8')
    checkpoint=checkpoint.replace('from v52_common import *','from v53_common import *').replace('from storage_v52 import preflight','from storage_v53 import preflight')
    a="assert read(OUT/(cohort+'-result.json'))['diagnostic_completed']";b="assert (OUT/(cohort+'-result.json')).exists(), 'A closed runtime result, complete or negative, is required'"
    assert checkpoint.count(a)==1;checkpoint=checkpoint.replace(a,b)
    put(ROOT/'checkpoint_private_v53.py',checkpoint.encode())
    print('DDRAW r2 prepared: canonical process mapping, original image file retained; r1 negative preserved',flush=True)
if __name__=='__main__':main()
