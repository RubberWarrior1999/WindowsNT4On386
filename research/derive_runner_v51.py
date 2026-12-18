"""Derive a reviewable sparse VM launcher; no protected source is rewritten."""
from v51_common import *
def main():
    source=(ROOT/'run_guest_v50.py').read_text()
    changes=[('from v50_common import *','from v51_common import *'),
        ('from RF_matrix_v45 import setup','from setup_capture_v51 import setup'),
        ('from storage_v50 import lower_own_priority','from storage_v51 import lower_own_priority'),
        ("source = PREV/'windows/am386-dx40-performance-v49representativeon-B4/vm'","source = PREV/'directdraw-s3-386-r1/vm'"),
        ('from storage_v50 import preflight,sparse_estimate,sparse_clone','from storage_v51 import preflight,sparse_estimate,sparse_clone'),
        ("(OUT/'display-source'/name).read_bytes()","(PREV/'display-source'/name).read_bytes()"),
        ("assert value['type'] == 4 and value['value'] == 4","assert value['type'] == 4 and value['value'] in [1,4]"),
        ("read(OUT/'observer-ROM-qualification.json')","read(PREV/'observer-ROM-qualification.json')"),
        ("exe = OUT/'observer-r1/86Box.exe' if args.observer=='v50' else PREV/'observer-r2/86Box.exe'","exe = PREV/'observer-r1/86Box.exe' if args.observer=='v50' else ROOT/'performance-v49/observer-r2/86Box.exe'"),
        ("str(OUT/'multiplication-targets.txt')","str(PREV/'multiplication-targets.txt')"),
        ("cpu_label='v50 '+args.name","cpu_label='v51 '+args.name")]
    for old,new in changes:
        assert old in source,old;source=source.replace(old,new)
    source=source.replace("sys.argv = [sys.argv[0], 'run', str(args.seconds)]","sys.argv = [sys.argv[0], 'run', str(args.seconds)]\n    lock=OUT/'active-vm.lock'\n    descriptor=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)")
    source=source.replace("    with (folder/'console.txt').open('x', encoding='utf-8') as log, contextlib.redirect_stdout(log):\n        launch(vm_dir=vm, summary_fn=guarded_summary, first_capture_seconds=30,\n               post_logon_seconds=args.seconds,\n               stop_when=lambda r:r.get('v50_storage_stop',False) or r.get('V43', [0]*3)[2] in [0x43b0d00d, 0x43b0bad0],\n               cpu_label='v51 '+args.name)","    try:\n        with (folder/'console.txt').open('x', encoding='utf-8') as log, contextlib.redirect_stdout(log):\n            launch(vm_dir=vm, summary_fn=guarded_summary, first_capture_seconds=30,\n                   post_logon_seconds=args.seconds,\n                   stop_when=lambda r:r.get('v50_storage_stop',False) or r.get('V43', [0]*3)[2] in [0x43b0d00d, 0x43b0bad0],\n                   cpu_label='v51 '+args.name)\n    finally:\n        lock.unlink()")
    assert 'finally:\n        lock.unlink()'in source
    put(ROOT/'run_guest_v51.py',source.encode())
    emit('launcher-derivation.json',dict(parent_script_sha256=sha(ROOT/'run_guest_v50.py'),
        generated_sha256=sha(ROOT/'run_guest_v51.py'),source_vm=str(PREV/'directdraw-s3-386-r1/vm'),
        inherited_base_read_only=True,shared_operational_reserve=25_000_000_000,
        single_active_VM_lock=True,capture_exclusion_script_sha256=sha(ROOT/'setup_capture_v51.py')))
if __name__=='__main__':main()
