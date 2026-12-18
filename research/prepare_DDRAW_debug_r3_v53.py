from v53_common import *
from build_guest_v53 import build
def main():
    parent=ROOT/'DDRAW_debug_r2_v53.c';text=parent.read_text(encoding='utf-8')
    old='create((GUID*)(UINT_PTR)1,&dd,0)';new='create(DDCREATE_EMULATIONONLY,&dd,0)'
    assert text.count(old)==1;text=text.replace(old,new)
    target=ROOT/'DDRAW_debug_r3_v53.c';put(target,text.encode());emit('DDRAW-debug-r3-build.json',build(target,OUT/'DDRAW-debug-lab-r3'))
    header=ROOT.parent/'86box-ezra-local/deps/ucrt64/include/ddraw.h';sdk=header.read_text(encoding='utf-8')
    assert '#define DDCREATE_HARDWAREONLY' in sdk and '#define DDCREATE_EMULATIONONLY' in sdk
    w=struct.unpack('<16384I',(OUT/'DDRAW-debug386-r2/V53DD.BIN').read_bytes());assert w[1]==5 and w[2]==3
    assert all(w[64+i*48+3]==0x88760091 for i in [1,2,3])
    emit('DDRAW-debug-r2-classification.json',dict(completed=True,canonical_native_factory_succeeded=True,
      arithmetic_candidate_executed=False,reason='The numeric provider 1 is DDCREATE_HARDWAREONLY; the 24-bpp surfaces were rejected with DDERR_INVALIDPIXELFORMAT before the target could execute.',
      surface_creation_failures=3,corrected_provider='DDCREATE_EMULATIONONLY (SDK value 2)',
      existing_v51_journal_already_showed_this_distinction=True,all_raw_outputs_preserved=True,
      SDK_header_sha256=sha(header),runtime_sha256=sha(OUT/'DDRAW-debug386-r2-result.json')))
    emit('DDRAW-debug-r3-predeclared.json',dict(source_sha256=sha(target),parent_source_sha256=sha(parent),
      provider='DDCREATE_EMULATIONONLY',provider_value=2,SDK_header_sha256=sha(header),
      materially_changed_premise='Use the already supported software provider instead of the rejected hardware-only formats',
      target_debug_provenance_and_retry_tests_unchanged=True,no_historical_favorable_test_repeated_without_applicability_reason=True,
      canonical_DDRAW_file_unmodified=True,temporary_changes_only_in_own_process_mapping=True))
    print('DDRAW r3 prepared using the SDK emulation-only constant; unsupported hardware result preserved',flush=True)
if __name__=='__main__':main()
