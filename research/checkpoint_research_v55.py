"""Compact, verifiable research checkpoint; never duplicate working disk images."""
from v55_common import *

def main():
    name=sys.argv[1];assert name.replace('-','').replace('_','').isalnum()
    budget(5_000_000);rows=[]
    paths=[ROOT/n for n in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    paths += [p for p in ROOT.glob('*v55*') if p.is_file()]
    paths += [p for p in OUT.rglob('*.json') if 'checkpoints' not in p.relative_to(OUT).parts]
    for path in sorted(set(paths)):
        data=path.read_bytes();digest=hashlib.sha256(data).hexdigest()
        blob=OUT/'checkpoints/content'/digest;put(blob,data)
        rows.append(dict(path=str(path.relative_to(ROOT)),bytes=len(data),sha256=digest,
            stored_content=str(blob.relative_to(ROOT))))
    latest=ROOT/'performance-v54/api-second-site386-r1-compact-checkpoint.json'
    later=list(OUT.glob('*compact-checkpoint.json'))
    if later:latest=max(later,key=lambda p:p.stat().st_mtime_ns)
    result=dict(checkpoint=name,created_UTC=utcnow(),session=read(OUT/'session.json'),
        artifacts=rows,latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),
        latest_working_disk_checkpoint_sha256=sha(latest),
        lock_owner=LOCK.read_text() if LOCK.exists() else None,
        VM_state_not_inferred_from_lock_alone=True,accepted_tests_not_replayed=True,
        partial_audit_or_preparation_not_called_admitted=True,full_disk_copies_created=0)
    emit('checkpoints/'+name+'.json',result)
    for row in rows:assert sha(ROOT/row['stored_content'])==row['sha256']
    receipt=OUT/'checkpoints'/(name+'.json')
    mutable('checkpoints/latest.json',dict(checkpoint=str(receipt.relative_to(ROOT)),sha256=sha(receipt),verified=True))
    print('Research checkpoint',name,len(rows),'CAS-backed artifacts; verified',flush=True)

if __name__=='__main__':main()
