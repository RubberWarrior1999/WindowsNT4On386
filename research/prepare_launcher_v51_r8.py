"""Stop an incomplete diagnostic after repeated evidence that its process exited."""
from v51_common import *
def main():
    source=(ROOT/'run_guest_v51_r7.py').read_text()
    source=source.replace("parser.add_argument('--profile-targets')","parser.add_argument('--profile-targets')\n    parser.add_argument('--watch-diagnostic',action='store_true')")
    source=source.replace('    def guarded_summary(data):','    health=dict(seen=False,signature=None,missing=0)\n    def guarded_summary(data):')
    needle="        result['v50_storage_stop']=free<35_000_000_000\n        return result"
    replacement="""        result['v50_storage_stop']=free<35_000_000_000
        if args.watch_diagnostic:
            words=result.get('V43',[]);running=any(p['name'].lower()=='u43lab.exe'for p in result.get('processes',[]))
            if len(words)>11:
                signature=(words[1],words[2],words[10],words[11])
                if running or 5100<=words[1]<=5590:health['seen']=True
                if health['seen']and not running and words[2]not in[0x43b0d00d,0x43b0bad0]:
                    health['missing']=health['missing']+1 if signature==health['signature']else 1
                    health['signature']=signature
                else:health['missing']=0
                result['v51_diagnostic_exited_without_completion']=health['missing']>=2
                result['v51_diagnostic_health']=dict(health)
        return result"""
    assert needle in source;source=source.replace(needle,replacement)
    source=source.replace("r.get('v50_storage_stop',False) or r.get('V43'", "r.get('v50_storage_stop',False) or r.get('v51_diagnostic_exited_without_completion',False) or r.get('V43'")
    needle="    assert result['V43'][2] in [0x43b0d00d, 0x43b0bad0]"
    replacement="""    incomplete=bool(result.get('v51_diagnostic_exited_without_completion'))
    if incomplete:
        emit(args.name+'-incomplete.json',dict(reason='Diagnostic process absent in two captures with unchanged incomplete marker',
             runtime_result_sha256=sha(folder/'reports/run/result.json'),guest_RAM_sha256=sha(folder/'reports/run/guest-ram.bin'),
             functional_pass=False,diagnostic_completion_not_claimed=True,partial_journal_will_be_retained=True))
    assert incomplete or result['V43'][2] in [0x43b0d00d, 0x43b0bad0]"""
    assert needle in source;source=source.replace(needle,replacement)
    source=source.replace("system_candidate_integrated=False,profile_targets_sha256=", "system_candidate_integrated=False,diagnostic_completed=not incomplete,profile_targets_sha256=")
    put(ROOT/'run_guest_v51_r8.py',source.encode())
    emit('launcher-r8.json',dict(parent_sha256=sha(ROOT/'run_guest_v51_r7.py'),runner_sha256=sha(ROOT/'run_guest_v51_r8.py'),
        decision='Avoid waiting blindly after a failed bounded fault fixture; retain RAM, runtime and partial journal',
        optional_health_check_requires_two_unchanged_markers_without_the_diagnostic_process=True,
        incomplete_diagnostic_never_reclassified_as_functional_pass=True,
        existing_completed_cohorts_not_repeated_or_modified=True))
    print('Bounded diagnostic health monitor prepared',flush=True)
if __name__=='__main__':main()
