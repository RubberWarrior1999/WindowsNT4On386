"""Reuse a verified private prepared VM, retaining each host attempt separately."""
from v51_common import *
def main():
    prior=OUT/'AddRef-timing-periodic386-r1'
    result=read(prior/'reports/run/result.json');assert result.get('started')==False and result.get('winerror')==5
    emit('private-desktop-r1-negative.json',dict(result=result,
        VM_started=False,Windows_executed=False,performance_samples_obtained=0,
        prepared_vm=str(prior/'vm'),reuse_safe_reason='CreateDesktop failed before CreateProcess; no emulator opened these disks',
        disk_hashes=[dict(path=str(p),sha256=sha(p))for p in (prior/'vm').glob('*.img')]))
    source=(ROOT/'run_guest_v51_r3.py').read_text()
    source=source.replace("parser.add_argument('--reuse-prepared',action='store_true')","parser.add_argument('--reuse-prepared',action='store_true')\n    parser.add_argument('--vm-from')")
    source=source.replace("vm = folder/'vm'","vm = (OUT/args.vm_from).resolve() if args.vm_from else folder/'vm'\n    assert vm.resolve().is_relative_to(OUT.resolve()),'Only private v51 images may be reused'")
    source=source.replace('if args.reuse_prepared:\n        for path in source.glob',"if args.vm_from:\n        assert vm.is_dir() and not(OUT/'active-vm.lock').exists()\n        clone_records.extend(dict(destination=str(p),sha256=sha(p),reused_private_image=True)for p in vm.glob('*.img'))\n    elif args.reuse_prepared:\n        for path in source.glob")
    source=source.replace("result = read(folder/'reports/run/result.json')","result = read(folder/'reports/run/result.json')\n    assert result.get('started',True) and 'V43'in result,('No Windows measurements',result)")
    put(ROOT/'run_guest_v51_r4.py',source.encode())
    emit('launcher-r4.json',dict(parent_sha256=sha(ROOT/'run_guest_v51_r3.py'),runner_sha256=sha(ROOT/'run_guest_v51_r4.py'),
        reuse_exclusively_within_v51=True,private_VM_was_not_started_by_failed_host_attempt=True))
if __name__=='__main__':main()
