"""Rebind verified runtime to new artifacts and the independently qualified observer."""
from v55_common import *

def main():
    put(ROOT/'build_guest_v55.py',(ROOT/'build_guest_v54.py').read_bytes().replace(b'from v54_common import *',b'from v55_common import *'))
    text=(ROOT/'checkpoint_private_v54.py').read_text().replace('from v54_common import *','from v55_common import *').replace('from storage_v54 import preflight','from storage_v55 import preflight')
    put(ROOT/'checkpoint_private_v55.py',text.encode())
    put(ROOT/'storage_v55.py',b'from v55_common import *\npreflight=budget\ndef sparse_estimate(p):return p.stat().st_size\ndef sparse_clone(a,b):raise AssertionError("Reuse the single verified working set")\n')
    text=(ROOT/'run_guest_v54.py').read_text().replace('from v54_common import *','from v55_common import *').replace('from storage_v54 import preflight,sparse_estimate,sparse_clone','from storage_v55 import preflight,sparse_estimate,sparse_clone')
    text=text.replace("choices=['v49','v50']","choices=['v49','v50','v55']")
    anchor="    parser.add_argument('--timing-debits',action='store_true')"
    assert text.count(anchor)==1
    text=text.replace(anchor,anchor+"\n    parser.add_argument('--aggregate-targets')\n    parser.add_argument('--phase-targets')")
    old="    exe = ROOT/'performance-v50/observer-r1/86Box.exe' if args.observer=='v50' else ROOT/'performance-v49/observer-r2/86Box.exe'"
    assert text.count(old)==1
    text=text.replace(old,"    exe = OUT/'aggregate-observer-r1/86Box.exe' if args.observer=='v55' else ROOT/'performance-v50/observer-r1/86Box.exe' if args.observer=='v50' else ROOT/'performance-v49/observer-r2/86Box.exe'")
    anchor='    launch = setup(exe, folder, vm)';assert text.count(anchor)==1
    extra='''    if args.observer=='v55':
        assert args.aggregate_targets and read(OUT/'aggregate-ROM-qualification.json')['passed']
        assert sha(exe)==read(OUT/'aggregate-ROM-qualification.json')['qualified_exe_sha256']
        assert read(OUT/'aggregate-host-qualification.json')['passed']
        os.environ['NT4_V55_TARGETS']=str((OUT/args.aggregate_targets).resolve())
        os.environ['NT4_V55_AGGREGATE']=str((folder/'route-aggregates.json').resolve())
        os.environ['NT4_V55_FLUSH_HITS']='65536'
        os.environ['NT4_V49_TRACE']=str((folder/'phase-and-init-events.jsonl').resolve())
        if args.phase_targets:os.environ['NT4_V49_TARGETS']=str((OUT/args.phase_targets).resolve())
        else:
            put(folder/'empty-event-targets.txt',b'')
            os.environ['NT4_V49_TARGETS']=str((folder/'empty-event-targets.txt').resolve())
'''
    text=text.replace(anchor,extra+anchor)
    text=text.replace("'NT4_V49_'))","'NT4_V49_', 'NT4_V55_'))")
    put(ROOT/'run_guest_v55.py',text.encode())
    emit('runtime-bindings.json',dict(runner_sha256=sha(ROOT/'run_guest_v55.py'),builder_sha256=sha(ROOT/'build_guest_v55.py'),
        checkpoint_sha256=sha(ROOT/'checkpoint_private_v55.py'),shared_lock= str(LOCK),
        one_reused_working_set=True,no_old_runner_modified=True,observer_must_be_qualified=True))
    print('New runtime bound; original tools untouched; aggregate observer qualification enforced',flush=True)

if __name__=='__main__':main()
