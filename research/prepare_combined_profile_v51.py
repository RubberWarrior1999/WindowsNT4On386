"""Profile the four existing arithmetic sites and the three selected RMW calls only."""
from v51_common import *
def main():
    lines=(PREV/'multiplication-targets.txt').read_text().splitlines();rows=[]
    parent=read(PREV/'multiply-profile-targets.json')
    for r in parent['targets']:rows.append(dict(r,category='arithmetic'))
    for r in read(OUT/'three-native-consumers.json')['rows']:
        image=pe(Path(r['source']).read_bytes());base=image.OPTIONAL_HEADER.ImageBase;call=r['call_rva'];raw=image.get_data(call,6)
        assert raw[:2]==b'\xff\x15'
        lines.append(f'{base+call:x} 6 1 0 32 {raw.hex()}')
        rows.append(dict(category='native-call',kind=1,module=r['module'],rva=call,base=base,pc=base+call,bytes=raw.hex(),source_sha256=r['sha256']))
    put(OUT/'combined-profile-targets.txt',('\n'.join(lines)+'\n').encode())
    emit('combined-profile-manifest.json',dict(targets=rows,expected_target_count=7,
        candidate_catalog_not_expanded=True,inherited_observer_exe_sha256=sha(PREV/'observer-r1/86Box.exe'),
        native_call_events_not_claimed_as_atomic_commit_events=True,
        absence_of_events_requires_loaded_base_checks_and_is_not_all_path_proof=True))
    capture=(ROOT/'setup_capture_v51_r2.py').read_text()
    needle="    put(folder/'quiet-capture-runner.py',source.encode())"
    replacement="    source=source.replace(\"(out/'guest-ram.bin').write_bytes(data);result=summarize(data)\",\"(out/'guest-ram.bin').write_bytes(data);result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)\")\n"+needle
    assert needle in capture;capture=capture.replace(needle,replacement)
    put(ROOT/'setup_capture_v51_r3.py',capture.encode())
    source=(ROOT/'run_guest_v51_r5.py').read_text().replace('from setup_capture_v51_r2 import setup','from setup_capture_v51_r3 import setup')
    source=source.replace("parser.add_argument('--expected-initial')","parser.add_argument('--expected-initial')\n    parser.add_argument('--profile-targets')")
    source=source.replace("os.environ['NT4_V49_TARGETS']=str(PREV/'multiplication-targets.txt')","os.environ['NT4_V49_TARGETS']=str((OUT/args.profile_targets).resolve())if args.profile_targets else str(PREV/'multiplication-targets.txt')")
    source=source.replace("system_candidate_integrated=False,lifecycle_trace_sha256=", "system_candidate_integrated=False,profile_targets_sha256=sha(OUT/args.profile_targets)if args.profile_targets else None,lifecycle_trace_sha256=")
    source=source.replace("print('v50 guest completed:'","print('v51 guest completed:'")
    put(ROOT/'run_guest_v51_r6.py',source.encode())
    emit('launcher-r6.json',dict(parent_sha256=sha(ROOT/'run_guest_v51_r5.py'),runner_sha256=sha(ROOT/'run_guest_v51_r6.py'),
        capture_policy_sha256=sha(ROOT/'setup_capture_v51_r3.py'),quiet_final_CPU_metadata_preserved=True,
        optional_seven_target_bounded_profile=True,original_guest_mechanisms_not_modified=True))
if __name__=='__main__':main()
