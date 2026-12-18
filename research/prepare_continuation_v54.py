"""Verify the sealed continuation and last closed checkpoint without rerunning tests."""
from v54_common import *
import zipfile

def main():
    assert not LOCK.exists() and not (OUT/'active-vm.lock').exists()
    before=budget(10_000_000)
    receipt=ROOT/'performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json'
    verified=read(ROOT/'performance-v53/DDRAW-CONTINUATION-20261208-VERIFIED.json')
    assert sha(receipt)==verified['receipt_sha256']
    rows=read(receipt)['artifacts']
    for row in rows:assert sha(ROOT/row['path'])==row['sha256'],row['path']
    checkpoint=read(ROOT/'performance-v53/DDRAW-function-precision386-r2-compact-checkpoint.json')
    archive=ROOT/checkpoint['archive'];assert sha(archive)==checkpoint['archive_sha256']
    manifest=checkpoint['manifest'];base=ROOT/manifest['base']
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for row in manifest['disks']:
            assert sha(base/row['name'])==row['base_sha256']
            changes={r['offset']:r for r in row['changes']};h=hashlib.sha256();offset=0
            with (base/row['name']).open('rb') as stream:
                while block:=stream.read(manifest['block_bytes']):
                    if offset in changes:
                        change=changes[offset];block=z.read(change['key'])
                        assert len(block)==change['length'] and hashlib.sha256(block).hexdigest()==change['sha256']
                    h.update(block);offset+=len(block)
            assert h.hexdigest()==row['sha256']==sha(WORK/row['name'])
    emit('resume-verification.json',dict(passed=True,parent_receipt_sha256=sha(receipt),
        artifacts_verified=len(rows),last_checkpoint_sha256=sha(archive),
        full_stream_SHA256_and_CRC_verified=True,current_working_disks_match=True,
        restore_or_disk_copy_required=False,accepted_tests_or_timings_rerun=False,
        previous_pilot_and_negative_results_preserved=True,storage=before))
    # Rebind tools into the new namespace. The old source files stay unchanged.
    builder=(ROOT/'build_guest_v53.py').read_text(encoding='utf-8').replace('from v53_common import *','from v54_common import *')
    put(ROOT/'build_guest_v54.py',builder.encode())
    checkpoint_source=(ROOT/'checkpoint_private_v53.py').read_text(encoding='utf-8')
    checkpoint_source=checkpoint_source.replace('from v53_common import *','from v54_common import *').replace('from storage_v53 import preflight','from storage_v54 import preflight')
    checkpoint_source=checkpoint_source.replace('vm.resolve().is_relative_to(OUT.resolve())','vm.resolve()==WORK.resolve()')
    put(ROOT/'checkpoint_private_v54.py',checkpoint_source.encode())
    runner=(ROOT/'run_guest_v53_r1.py').read_text(encoding='utf-8')
    runner=runner.replace('from v53_common import *','from v54_common import *')
    runner=runner.replace('from storage_vm_v53 import preflight,sparse_estimate,sparse_clone','from storage_v54 import preflight,sparse_estimate,sparse_clone')
    runner=runner.replace("vm.resolve().is_relative_to(OUT.resolve()),'Only private v53 images may be reused'","vm.resolve()==WORK.resolve(),'Only the verified private working set may be reused'")
    runner=runner.replace("read(PREV/'observer-ROM-qualification.json')","read(ROOT/'performance-v50/observer-ROM-qualification.json')")
    runner=runner.replace("str(PREV/'multiplication-targets.txt')","str(ROOT/'performance-v50/multiplication-targets.txt')")
    # Shared project lock is acquired before entering the inherited preparation.
    runner=runner.replace("if __name__ == '__main__':\n    main()",'''if __name__ == '__main__':
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
    os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:main()
    finally:LOCK.unlink()
''')
    assert 'os.open(LOCK' in runner and 'vm.resolve()==WORK.resolve()' in runner
    put(ROOT/'run_guest_v54.py',runner.encode())
    emit('runtime-bindings.json',dict(parent_runner_sha256=sha(ROOT/'run_guest_v53_r1.py'),
        runner_sha256=sha(ROOT/'run_guest_v54.py'),builder_sha256=sha(ROOT/'build_guest_v54.py'),
        shared_lock_before_disk_preparation=True,one_reused_working_set=True,
        old_tools_unmodified=True,system_candidate_admitted=False))
    print('R53 receipt and last checkpoint verified; no tests rerun; V54 tools bound',flush=True)

if __name__=='__main__':main()
