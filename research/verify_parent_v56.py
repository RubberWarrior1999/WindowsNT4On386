"""Verify sealed v55 evidence and stream-reconstruct delta without creating disk copies."""
from v56_common import *
import zipfile

def main():
    budget(4_000_000);old=ROOT/'performance-v55';receipt=read(old/'FINAL-RECEIPT-20261210.json')
    docs={'AGENTS.md','CURRENT-STATE.md'};verified=[];amended=[]
    for row in receipt['artifacts']:
        p=Path(row['path']);p=p if p.is_absolute()else ROOT/p
        rel=str(p.relative_to(ROOT))if p.is_relative_to(ROOT)else str(p)
        if rel in docs:
            if rel=='AGENTS.md':data=(OUT/'parent-project-AGENTS.md').read_bytes()
            else:data=p.read_bytes()[:row['bytes']]
            assert hashlib.sha256(data).hexdigest()==row['sha256'],rel
            amended.append(dict(path=rel,original_prefix_or_copy_verified=True));continue
        assert sha(p)==row['sha256'],str(p);verified.append(rel)
    latest=read(old/'checkpoints/latest.json');assert latest==receipt['final_checkpoint']
    cp=ROOT/latest['checkpoint'];assert sha(cp)==latest['sha256'];cas=read(cp)
    for row in cas['artifacts']:assert sha(ROOT/row['stored_content'])==row['sha256']
    checkpoint=old/'selected-route-steady386-r2-compact-checkpoint.json'
    assert sha(checkpoint)==receipt['latest_working_disk_checkpoint_sha256']
    record=read(checkpoint);archive_path=ROOT/record['archive'];assert sha(archive_path)==record['archive_sha256']
    assert not LOCK.exists(),'WORK may be active; do not take a divergent snapshot'
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    disk_rows=[]
    try:
        with zipfile.ZipFile(archive_path)as archive:
            assert archive.testzip()is None;manifest=json.loads(archive.read('manifest.json'))
            assert manifest==record['manifest']
            for row in manifest['disks']:
                base=ROOT/manifest['base']/row['name'];assert sha(base)==row['base_sha256']
                changes={r['offset']:r for r in row['changes']};h=hashlib.sha256();offset=0
                with base.open('rb')as inp:
                    while block:=inp.read(manifest['block_bytes']):
                        if offset in changes:
                            change=changes[offset];block=archive.read(change['key']);assert len(block)==change['length']and hashlib.sha256(block).hexdigest()==change['sha256']
                        h.update(block);offset+=len(block)
                assert offset==row['length']and h.hexdigest()==row['sha256']
                actual=sha(WORK/row['name'])
                disk_rows.append(dict(name=row['name'],reconstructed_sha256=h.hexdigest(),WORK_sha256=actual,WORK_equal=actual==row['sha256']))
            for row in manifest['files']:assert hashlib.sha256(archive.read(row['name'])).hexdigest()==row['sha256']
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    integrity=read(old/'closure-integrity-final.json')
    for r in integrity['protected_references']+integrity['protected_source_modules']:assert sha(Path(r['path'])if Path(r['path']).is_absolute()else ROOT/r['path'])==r['sha256']
    emit('parent-resumption-verification.json',dict(time_UTC=utcnow(),parent_receipt_sha256=sha(old/'FINAL-RECEIPT-20261210.json'),
        artifact_hashes_verified=len(verified),authorized_continuity_amendments=amended,CAS_blobs_verified=len(cas['artifacts']),
        delta_archive_sha256=sha(archive_path),ZIP_CRC_passed=True,full_stream_reconstruction_passed=True,disks=disk_rows,
        WORK_safe_to_reuse=all(r['WORK_equal']for r in disk_rows),functional_tests_not_replayed=True,
        full_disk_copies_created=0,budget=budget()))
    print('Parent verified:',len(verified),'artifact hashes;',len(cas['artifacts']),'CAS blobs; full delta/CRC; WORK equals checkpoint:',all(r['WORK_equal']for r in disk_rows),flush=True)

if __name__=='__main__':main()
