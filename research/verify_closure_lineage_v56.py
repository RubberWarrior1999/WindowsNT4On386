"""Closure-only parent immutability and latest WORK delta reconstruction.

Never restore the v55 WORK state over the legitimately advanced v56 disks.
No proof, ROM, PIT or Windows replay.
"""
from v56_common import *
import zipfile,psutil


def main():
    assert datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])
    status=read(OUT/'final-followups-resource-wait.json')
    assert status['state']not in['WAITING_RESOURCE','STARTING','RUNNING','JOB_COMPLETE']
    try:
        p=psutil.Process(status['PID']);assert abs(p.create_time()-status['process_birth'])>1,'Own coordinator still running'
    except psutil.NoSuchProcess:pass
    assert not LOCK.exists()
    old=ROOT/'performance-v55';receipt=read(old/'FINAL-RECEIPT-20261210.json');normal=0;amended=[]
    for row in receipt['artifacts']:
        path=Path(row['path']);path=path if path.is_absolute()else ROOT/path
        rel=str(path.relative_to(ROOT))if path.is_relative_to(ROOT)else str(path)
        if rel in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:
            raw=(OUT/'parent-project-AGENTS.md').read_bytes()if rel=='AGENTS.md'else(OUT/('parent-'+rel.removesuffix('.md')+'-receipt-exact.md')).read_bytes()
            assert hashlib.sha256(raw).hexdigest()==row['sha256']
            if rel in['CURRENT-STATE.md','INTERRUPTIONS.md']:
                norm=lambda b:b.decode('utf-8').replace('\r\n','\n').replace('\r','\n')
                assert norm(path.read_bytes()).startswith(norm(raw))
            amended.append(dict(path=rel,exact_original_receipt_copy_verified=True,
                current_normalized_text_prefix_verified=rel in['CURRENT-STATE.md','INTERRUPTIONS.md']))
        else:assert sha(path)==row['sha256'],rel;normal+=1
    previous=read(old/'checkpoints/latest.json');assert previous==receipt['final_checkpoint']
    path=ROOT/previous['checkpoint'];assert sha(path)==previous['sha256'];cp=read(path)
    for row in cp['artifacts']:assert sha(ROOT/row['stored_content'])==row['sha256']
    choices=[old/'selected-route-steady386-r2-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json'))
    latest=max(choices,key=lambda p:p.stat().st_mtime_ns);record=read(latest);assert record['passed']
    archivepath=ROOT/record['archive'];assert sha(archivepath)==record['archive_sha256']
    token='V56-CLOSURE-READONLY-'+str(os.getpid());fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
    os.write(fd,token.encode());os.close(fd);disks=[]
    try:
        with zipfile.ZipFile(archivepath)as archive:
            assert archive.testzip()is None;manifest=json.loads(archive.read('manifest.json'));assert manifest==record['manifest']
            for row in manifest['disks']:
                base=ROOT/manifest['base']/row['name'];assert sha(base)==row['base_sha256'];changes={r['offset']:r for r in row['changes']}
                digest=hashlib.sha256();offset=0
                with base.open('rb')as stream:
                    while block:=stream.read(manifest['block_bytes']):
                        if offset in changes:
                            c=changes[offset];block=archive.read(c['key']);assert len(block)==c['length']and hashlib.sha256(block).hexdigest()==c['sha256']
                        digest.update(block);offset+=len(block)
                actual=sha(WORK/row['name']);assert offset==row['length']and digest.hexdigest()==row['sha256']==actual
                disks.append(dict(name=row['name'],sha256=actual,bytes=offset,full_reconstruction_equals_WORK=True))
            for row in manifest['files']:assert hashlib.sha256(archive.read(row['name'])).hexdigest()==row['sha256']
    finally:assert LOCK.read_text()==token;LOCK.unlink()
    emit('closure-lineage.json',dict(time_UTC=utcnow(),parent_receipt_sha256=sha(old/'FINAL-RECEIPT-20261210.json'),
        immutable_parent_artifacts_verified=normal,continuity_original_copy_or_prefix_verified=amended,parent_CAS_blobs_verified=len(cp['artifacts']),
        parent_final_checkpoint_unchanged=True,latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),latest_working_disk_checkpoint_sha256=sha(latest),
        delta_archive_sha256=sha(archivepath),delta_archive_bytes=archivepath.stat().st_size,ZIP_CRC_verified=True,
        disks=disks,WORK_not_restored_or_changed=True,no_full_duplicate_images_created=True,
        no_accepted_proof_CPU_PIT_OS_replay=True,coordinator_terminal=status['state'],foreign_processes_not_modified=True,budget=budget()))
    print('Closure lineage:',normal,'parent artifacts;',len(cp['artifacts']),'CAS blobs; latest delta fully reconstructed and WORK equal; no restoration/replay',flush=True)


if __name__=='__main__':main()
