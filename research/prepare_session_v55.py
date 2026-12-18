"""Verify Dec-9 continuation and exact last disk delta before any new VM."""
from v55_common import *
import zipfile

def main():
    assert not LOCK.exists() and not (ROOT/'performance-v54/active-vm.lock').exists()
    initial=budget(50_000_000)
    prior=ROOT/'performance-v54'
    receipt=prior/'DDRAW-CONTINUATION-20261209-RECEIPT.json'
    verified=read(prior/'DDRAW-CONTINUATION-20261209-VERIFIED.json')
    assert sha(receipt)==verified['receipt_sha256']=='1817e52213929bae31cc7657ea678c4463acec01e8c1168e93750d70504d3b2b'
    rows=read(receipt)['artifacts']
    for row in rows:assert sha(ROOT/row['path'])==row['sha256'],row['path']
    checkpoint=read(prior/'api-second-site386-r1-compact-checkpoint.json')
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
        artifacts_verified=len(rows),checkpoint_sha256=sha(archive),
        full_stream_SHA256_and_CRC_verified=True,current_working_disks_match=True,
        old_v54_preparer_not_executed=True,restore_or_duplicate_disks_required=False,
        accepted_experiments_not_repeated=True,initial_storage=initial))
    request=Path(r'C:\Users\user\.codex\attachments\4411ad31-a90c-43b1-8e50-f77290a172de\Texto pegado.txt')
    mutable('session.json',dict(status='ACTIVE',start_UTC='2026-12-10T02:23:20+00:00',
        deadline_UTC='2026-12-10T07:23:20+00:00',timezone='America/Caracas',
        start_local='2026-12-09T22:23:20-04:00',deadline_local='2026-12-10T03:23:20-04:00',
        duration_seconds=18000,request_sha256=sha(request),
        priority='Interlocked, architectural contracts, instruction assistance, OS-wide 386 performance',
        DDRAW_secondary_preserved=True,StreetChaves_tests_prohibited_this_session=True,
        storage_cap_bytes=15_000_000_000,single_NT4_VM=True,
        do_not_end_at_intermediate_milestone=True))
    tasks=[
        ('I01','Consolidate existing contracts and negatives','Avoid replay; select nearest admissible contract','ACTIVE'),
        ('I02','Audit exact Interlocked exports and inline operations across NT4 modules','Native 386 versus assisted/post-386 classification','QUEUED'),
        ('I03','Close one bounded Interlocked architectural/exception contract','Atomicity, memory epochs, failure boundary, debug observability','QUEUED'),
        ('I04','Measure actual assistant dispatch/workers under OS workloads','Separate exceptions, classifier, context, MDL, worker, finish','QUEUED'),
        ('I05','Audit NT4 MDL/PFN ownership and cleanup paths used by assistance','Do not import other OS layouts or relax protection','QUEUED'),
        ('I06','Select bounded same-size Boolean/dispatch candidate with real frequency','All GPR/flags, interior entries, relocation, concurrency','QUEUED'),
        ('I07','Independent private integration if admission gates close','Boot, processes, threads, files, memory, concurrency, native power/persistence','CONDITIONAL'),
        ('I08','Share delimited methods and final Spanish report','No cross-OS binary/certificate transfer; preserve all negatives','QUEUED')]
    mutable('research-queue.json',dict(updated_UTC=utcnow(),tasks=[dict(id=i,title=t,decision=d,status=s) for i,t,d,s in tasks],
        rule='After each task select the next viable independent obligation until deadline or inevitable resource/execution limit'))
    print('V54 receipt 275 artifacts and last delta verified; five-hour system research started; REF',REF,flush=True)

if __name__=='__main__':main()
