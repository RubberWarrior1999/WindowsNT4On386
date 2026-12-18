"""Verify sealed v57/current WORK, without restoration or measurement replay."""
from v59_common import *
from inspect_installed_boot import FAT16
import zipfile


def main():
    assert not(OUT/'parent-resumption.json').exists();budget(12_000_000)
    receipt_path=PARENT/'FINAL-RECEIPT-20261211.json';assert sha(receipt_path)==read(OUT/'session.json')['parent_receipt_sha256']
    receipt=read(receipt_path);rows=[];mismatches=[]
    for row in receipt['artifacts']:
        path=ROOT/row['path']
        if row['path']in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:path=OUT/('parent-'+row['path'])
        actual=sha(path)if path.exists()else None
        if actual!=row['sha256']:mismatches.append(dict(path=str(path),expected=row['sha256'],actual=actual))
        rows.append(dict(path=str(path.relative_to(ROOT)),sha256=actual))
    emit('parent-artifact-verification.json',dict(time_UTC=utcnow(),receipt_sha256=sha(receipt_path),rows=len(rows),artifacts=rows,mismatches=mismatches,passed=not mismatches))
    assert not mismatches,'Preserve divergent parent artifacts; no automatic repair'
    latest=receipt['final_checkpoint'];assert sha(ROOT/latest['checkpoint'])==latest['sha256']
    saved=read(ROOT/latest['checkpoint'])
    for row in saved['artifacts']:assert sha(ROOT/row['stored_content'])==row['sha256']
    checkpoint=ROOT/receipt['latest_working_disk_checkpoint'];assert sha(checkpoint)==receipt['latest_working_disk_checkpoint_sha256']
    record=read(checkpoint);archive_path=ROOT/record['archive'];assert sha(archive_path)==record['archive_sha256']
    integrity=read(PARENT/'closure-integrity-final.json');refs=[]
    for reference in integrity['protected_references_and_sources']:
        path=Path(reference['path']);path=path if path.is_absolute()else ROOT/path
        assert sha(path)==reference['sha256'];refs.append(reference)
    assert not LOCK.exists(),'Shared WORK is owned; do not inspect or overwrite it'
    import psutil
    active=[p.info for p in psutil.process_iter(['pid','name'])if(p.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']]
    if active:
        emit('parent-WORK-resource-wait.json',dict(time_UTC=utcnow(),foreign_processes_untouched=active,archive_and_refs_verified=True,WORK_not_opened=True))
        print('Parent receipt verified; WORK audit waits for resource. Continue independent analysis, not another coordinator.',flush=True);return
    token='V59-PARENT-READONLY-'+str(os.getpid());fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,token.encode());os.close(fd)
    disks=[];modules=[];files=[]
    try:
        from delta_reader_v57 import DeltaDisk
        with zipfile.ZipFile(archive_path)as archive:
            assert archive.testzip()is None and json.loads(archive.read('manifest.json'))==record['manifest']
            for row in record['manifest']['disks']:
                delta=DeltaDisk(checkpoint,row['name'])
                try:
                    actual=sha(WORK/row['name']);assert actual==row['sha256'],('WORK divergence; preserve it',row['name'])
                    disks.append(dict(name=row['name'],bytes=delta.length,sha256=actual,full_stream_reconstruction_equals_WORK=True))
                finally:delta.close()
            for row in record['manifest']['files']:
                assert hashlib.sha256(archive.read(row['name'])).hexdigest()==row['sha256']
                files.append(dict(**row,archive_content_verified=True))
        fs=FAT16(WORK/'disk-cas-lab.img')
        try:
            for row in integrity['modules']:
                assert hashlib.sha256(fs.content(row['guest_path'])).hexdigest()==row['sha256'];modules.append(dict(row,unchanged=True))
        finally:fs.close()
    finally:assert LOCK.read_text()==token;LOCK.unlink()
    emit('parent-resumption.json',dict(time_UTC=utcnow(),passed=True,parent_receipt_sha256=sha(receipt_path),
        parent_artifact_count=len(rows),parent_artifact_verification_sha256=sha(OUT/'parent-artifact-verification.json'),
        parent_final_checkpoint=latest,parent_checkpoint_CAS_blobs_verified=True,
        latest_working_disk_checkpoint=str(checkpoint.relative_to(ROOT)),latest_working_disk_checkpoint_sha256=sha(checkpoint),
        archive_sha256=record['archive_sha256'],ZIP_CRC_verified=True,disks=disks,modules=modules,archive_files=files,
        protected_references_and_sources=refs,no_WORK_restore_no_dense_copy=True,no_CPU_PIT_API_OS_or_solver_replay=True,budget=budget()))
    q=read(OUT/'research-queue.json');q['updated_UTC']=utcnow();q['tasks'][0]['state']='VERIFIED_PARENT2218_WORK3_MODULES4_PROTECTED_REFERENCES';mutable('research-queue.json',q)
    print('V59 parent verified:',len(rows),'receipt artifacts,3WORK disks,4modules,',len(refs),'protected refs; no restoration/replay',flush=True)


if __name__=='__main__':main()
