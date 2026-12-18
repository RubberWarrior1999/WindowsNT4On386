from v55_common import *

def main():
    text=(ROOT/'qualify_aggregate_v55.py').read_text()
    marker="def rom():\n    assert not LOCK.exists()"
    assert text.count(marker)==1
    text=text.replace(marker,"def rom():\n    from vm_preflight_v55 import require_idle\n    require_idle('aggregate-ROM')\n    assert not LOCK.exists()")
    put(ROOT/'qualify_aggregate_v55_r2.py',text.encode())
    text=(ROOT/'run_guest_v55.py').read_text()
    marker="    args = parser.parse_args()";assert text.count(marker)==1
    text=text.replace(marker,marker+"\n    from vm_preflight_v55 import require_idle\n    require_idle('NT4-'+args.name)")
    put(ROOT/'run_guest_v55_r2.py',text.encode())
    emit('launcher-r2-bindings.json',dict(previous_runner_sha256=sha(ROOT/'run_guest_v55.py'),
        runner_sha256=sha(ROOT/'run_guest_v55_r2.py'),ROM_runner_sha256=sha(ROOT/'qualify_aggregate_v55_r2.py'),
        preflight_sha256=sha(ROOT/'vm_preflight_v55.py'),coordinator_unchanged=True,
        no_foreign_emulator_stop_or_suspend=True,known_sandbox_inventory_limitation_preserved=True))
    print('Host-visible preflights added to new launchers; no emulator started',flush=True)

if __name__=='__main__':main()
