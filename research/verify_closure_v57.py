"""Read-only final integrity checks; no restoration or architectural test replay."""
from v57_common import *
from inspect_installed_boot import FAT16
from delta_reader_v57 import DeltaDisk


def main():
    assert not experiment_window_open(),'Reserve this operation for final closure'
    for p in OUT.glob('*-resource-wait*.json'):
        assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    assert not LOCK.exists();budget(8_000_000)
    checkpoints=[ROOT/'performance-v56/CAS-window386-r1-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json'))
    latest=max(checkpoints,key=lambda p:p.stat().st_mtime_ns);record=read(latest)
    token='V57-FINAL-READONLY-VERIFY-'+str(os.getpid())
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,token.encode());os.close(fd)
    disks=[];modules=[]
    expected=read(ROOT/'performance-v56/closure-integrity-final.json')
    try:
        for row in record['manifest']['disks']:
            disk=DeltaDisk(latest,row['name'])
            try:
                actual=sha(WORK/row['name']);assert actual==row['sha256'],('WORK divergence preserved; do not restore',row['name'])
                disks.append(dict(name=row['name'],bytes=disk.length,sha256=actual,full_reconstruction_and_WORK_equal=True))
            finally:disk.close()
        fs=FAT16(WORK/'disk-cas-lab.img')
        try:
            for row in expected['modules']:
                actual=hashlib.sha256(fs.content(row['guest_path'])).hexdigest();assert actual==row['sha256']
                modules.append(dict(row,unchanged=True))
        finally:fs.close()
    finally:assert LOCK.read_text()==token;LOCK.unlink()
    refs=[]
    for row in expected['protected_references']+expected['protected_source_modules']:
        path=Path(row['path']);path=path if path.is_absolute()else ROOT/path
        assert sha(path)==row['sha256'];refs.append(row)
    parent_receipt=ROOT/'performance-v56/FINAL-RECEIPT-20261210.json'
    assert sha(parent_receipt)=='9778a762fb7362598bb048318e6931b4079affecce87c98553171c5fb746c64f'
    parent=read(parent_receipt);parent_rows=[]
    root_names=['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']
    for row in parent['artifacts']:
        path=ROOT/row['path']
        if row['path']in root_names:
            path=OUT/('parent-'+row['path'])
            if row['path']!='AGENTS.md':assert(ROOT/row['path']).read_bytes().startswith(path.read_bytes())
        assert sha(path)==row['sha256'],('Preserve divergent parent artifact; no automatic repair',str(path))
        parent_rows.append(dict(path=str(path.relative_to(ROOT)),sha256=row['sha256']))
    earliest=min([p for p in(OUT/'checkpoints').glob('*.json')if p.name!='latest.json'],key=lambda p:read(p)['created_UTC'])
    first=read(earliest);initial_agents=next(r for r in first['artifacts']if r['path']=='AGENTS.md')
    initial_content=ROOT/initial_agents['stored_content'];assert sha(initial_content)==initial_agents['sha256']
    assert(ROOT/'AGENTS.md').read_bytes().startswith(initial_content.read_bytes())
    result=dict(time_UTC=utcnow(),latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),
        latest_working_disk_checkpoint_sha256=sha(latest),archive_sha256=record['archive_sha256'],
        archive_bytes=record['archive_bytes'],ZIP_CRC_and_full_stream_reconstruction_verified=True,
        disks=disks,modules=modules,protected_references_and_sources=refs,
        parent_receipt_sha256=sha(parent_receipt),all_parent_artifact_hashes_reverified=True,
        parent_artifact_count=len(parent_rows),parent_CURRENT_STATE_and_INTERRUPTION_exact_prefixes_preserved=True,
        parent_AGENTS_archived_exact_not_claimed_current_root_prefix=True,
        active_AGENTS_new_v57_scope_since_first_checkpoint=True,
        earliest_AGENTS_checkpoint=str(earliest.relative_to(ROOT)),earliest_AGENTS_checkpoint_sha256=sha(earliest),
        active_AGENTS_exact_v57_prefix_preserved=True,
        no_WORK_restore_no_dense_copy_no_CPU_PIT_OS_solver_replay=True,
        shared_lock_released=True,budget=budget())
    emit('closure-integrity-final.json',result)
    emit('closure-parent-artifacts-final.json',dict(time_UTC=utcnow(),artifacts=parent_rows))
    print('Closure verified:',len(disks),'WORK disks,',len(modules),'modules,',len(refs),'protected references/sources,',len(parent_rows),'parent artifacts; no restoration',flush=True)


if __name__=='__main__':main()
