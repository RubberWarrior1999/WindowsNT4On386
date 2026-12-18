"""CAS-backed checkpoint; never read unsealed live cohort outputs."""
from v58_common import *


def main():
    name=sys.argv[1];assert name.replace('-','').replace('_','').isalnum();budget(12_000_000)
    live=[]
    for path in OUT.glob('*resource-wait*.json'):
        row=read(path)
        if row.get('state')in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']and row.get('active_folder'):
            live.append(OUT/row['active_folder'])
    paths=[ROOT/n for n in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    paths += [p for p in ROOT.glob('*v58*')if p.is_file()]
    paths += [p for pattern in ['*.json','*.md','*.py','*.h','*.c','*.asm']for p in OUT.rglob(pattern)if 'checkpoints'not in p.relative_to(OUT).parts]
    rows=[];excluded=[]
    for path in sorted(set(paths)):
        if any(folder==path or folder in path.parents for folder in live):excluded.append(str(path.relative_to(ROOT)));continue
        data=path.read_bytes();digest=hashlib.sha256(data).hexdigest();blob=OUT/'checkpoints/content'/digest;put(blob,data);assert sha(blob)==digest
        rows.append(dict(path=str(path.relative_to(ROOT)),bytes=len(data),sha256=digest,stored_content=str(blob.relative_to(ROOT))))
    parent=read(PARENT/'FINAL-RECEIPT-20261211.json')
    choices=[ROOT/parent['latest_working_disk_checkpoint']]+list(OUT.glob('*compact-checkpoint.json'))
    latest=max(choices,key=lambda p:p.stat().st_mtime_ns)
    record=dict(checkpoint=name,created_UTC=utcnow(),session=read(OUT/'session.json'),artifacts=rows,
        latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),latest_working_disk_checkpoint_sha256=sha(latest),
        parent_receipt_sha256=sha(PARENT/'FINAL-RECEIPT-20261211.json'),
        lock_owner=LOCK.read_text()if LOCK.exists()else None,
        active_unsealed_cohort_folders=[str(p.relative_to(ROOT))for p in live],live_mutable_outputs_excluded=excluded,
        source_recovery_not_universal_CPU_or_system_admission_certificate=True,
        timebox_checkpoint_is_final=read(OUT/'session.json')['status']=='COMPLETE_TIMEBOX',
        accepted_campaigns_not_replayed_without_new_obligation=True,no_full_disk_copies_created=True)
    emit('checkpoints/'+name+'.json',record);path=OUT/'checkpoints'/(name+'.json')
    mutable('checkpoints/latest.json',dict(checkpoint=str(path.relative_to(ROOT)),sha256=sha(path),verified=True))
    print('V58 checkpoint',name,len(rows),'CAS-backed artifacts; live outputs excluded',len(excluded),flush=True)


if __name__=='__main__':main()
