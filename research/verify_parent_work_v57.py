"""Verify the exact v56 delta, current WORK and protected binaries; never restore."""
from v57_common import *
from inspect_installed_boot import FAT16
import zipfile


def main():
    budget(8_000_000);old=ROOT/'performance-v56';receipt=read(old/'FINAL-RECEIPT-20261210.json')
    assert sha(old/'FINAL-RECEIPT-20261210.json')=='9778a762fb7362598bb048318e6931b4079affecce87c98553171c5fb746c64f'
    for name in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:
        row=next(r for r in receipt['artifacts']if r['path']==name);assert sha(OUT/('parent-'+name))==row['sha256']
    latest=receipt['final_checkpoint'];assert sha(ROOT/latest['checkpoint'])==latest['sha256']
    delta=ROOT/receipt['latest_working_disk_checkpoint'];assert sha(delta)==receipt['latest_working_disk_checkpoint_sha256']
    record=read(delta);archivepath=ROOT/record['archive'];assert sha(archivepath)==record['archive_sha256']
    assert not LOCK.exists(),'Do not inspect or overwrite a working set owned by another task'
    token='V57-PARENT-VERIFY-'+str(os.getpid());fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,token.encode());os.close(fd)
    disks=[];modules=[]
    try:
        with zipfile.ZipFile(archivepath)as archive:
            assert archive.testzip()is None;manifest=json.loads(archive.read('manifest.json'));assert manifest==record['manifest']
            for row in manifest['disks']:
                base=ROOT/manifest['base']/row['name'];assert sha(base)==row['base_sha256']
                changes={r['offset']:r for r in row['changes']};digest=hashlib.sha256();offset=0
                with base.open('rb')as stream:
                    while block:=stream.read(manifest['block_bytes']):
                        if offset in changes:
                            c=changes[offset];block=archive.read(c['key']);assert len(block)==c['length']and hashlib.sha256(block).hexdigest()==c['sha256']
                        digest.update(block);offset+=len(block)
                actual=sha(WORK/row['name']);assert offset==row['length']and digest.hexdigest()==row['sha256']==actual,('WORK diverged; preserve it',row['name'])
                disks.append(dict(name=row['name'],bytes=offset,sha256=actual,reconstructed_equals_WORK=True))
            for row in manifest['files']:assert hashlib.sha256(archive.read(row['name'])).hexdigest()==row['sha256']
        expected=read(old/'closure-integrity-final.json');fs=FAT16(WORK/'disk-cas-lab.img')
        try:
            for row in expected['modules']:
                raw=fs.content(row['guest_path']);actual=hashlib.sha256(raw).hexdigest();assert actual==row['sha256'];modules.append(dict(module=row['module'],sha256=actual,unchanged=True))
        finally:fs.close()
    finally:assert LOCK.read_text()==token;LOCK.unlink()
    refs=[]
    for row in expected['protected_references']+expected['protected_source_modules']:
        p=Path(row['path']);p=p if p.is_absolute()else ROOT/p;assert sha(p)==row['sha256'];refs.append(row)
    emit('parent-resumption.json',dict(time_UTC=utcnow(),parent_receipt_sha256=sha(old/'FINAL-RECEIPT-20261210.json'),
        prior2842_artifact_read_verification_sha256=sha(OUT/'parent-receipt-read-verification.json'),
        final_checkpoint=latest,parent_exact_continuity_copies_verified=3,delta_checkpoint=str(delta.relative_to(ROOT)),delta_checkpoint_sha256=sha(delta),
        archive_sha256=sha(archivepath),ZIP_CRC_verified=True,full_stream_reconstruction_verified=True,WORK_equals_verified_delta=True,
        disks=disks,modules=modules,protected_references_and_source_modules=refs,
        no_WORK_restoration_no_full_duplicate_images=True,no_accepted_CPU_PIT_OS_or_solver_replay=True,budget=budget()))
    print('V57 parent:exact v56 delta reconstructed/CRC;3WORK disks equal;4modules and protected ISO/sources intact; no restoration/replay',flush=True)


if __name__=='__main__':main()
