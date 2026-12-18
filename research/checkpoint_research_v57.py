"""CAS-backed checkpoint excluding live cohort outputs while its single coordinator runs."""
from v57_common import *

def main():
    name=sys.argv[1];assert name.replace('-','').replace('_','').isalnum();budget(8_000_000)
    live=[]
    for path in OUT.glob('*-resource-wait*.json'):
        r=read(path)
        if r['state']in['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']:
            live.append(OUT/r.get('active_folder',path.name.removesuffix('-resource-wait.json')))
            if path.name=='native-followups-resource-wait.json':
                folders={'full-service-qualification':'full-service-PIT/qualification/r1',
                    'full-service-measurement':'full-service-PIT/measurement/r1','AddLarge-DB':'AddLarge-DB/r1'}
                if r.get('job')in folders:live.append(OUT/folders[r['job']])
    paths=[ROOT/n for n in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    paths += [p for p in ROOT.glob('*v57*')if p.is_file()]
    paths += [p for pattern in['*.json','*.md','*.py']for p in OUT.rglob(pattern)if 'checkpoints'not in p.relative_to(OUT).parts]
    rows=[];excluded=[]
    for path in sorted(set(paths)):
        if any(folder in path.parents for folder in live):excluded.append(str(path.relative_to(ROOT)));continue
        data=path.read_bytes();digest=hashlib.sha256(data).hexdigest();blob=OUT/'checkpoints/content'/digest;put(blob,data)
        assert sha(blob)==digest;rows.append(dict(path=str(path.relative_to(ROOT)),bytes=len(data),sha256=digest,stored_content=str(blob.relative_to(ROOT))))
    choices=[ROOT/'performance-v56/CAS-window386-r1-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json'))
    latest=max(choices,key=lambda p:p.stat().st_mtime_ns)
    record=dict(checkpoint=name,created_UTC=utcnow(),session=read(OUT/'session.json'),artifacts=rows,
        latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),latest_working_disk_checkpoint_sha256=sha(latest),
        lock_owner=LOCK.read_text()if LOCK.exists()else None,active_unsealed_cohort_folders=[str(p.relative_to(ROOT))for p in live],
        live_mutable_outputs_excluded=excluded,scientific_evidence_not_a_global_architectural_certificate_or_system_admission=True,
        timebox_checkpoint_is_final=read(OUT/'session.json')['status']=='COMPLETE_TIMEBOX',
        accepted_CPU_PIT_OS_tests_not_replayed=True,
        parent_formal_replay_exception_preserved='v56 PrepareWrite15 queries accidentally replayed; no v57 replay claimed',
        parent_scope_corrections_retained=True,full_disk_copies_created=0)
    emit('checkpoints/'+name+'.json',record);receipt=OUT/'checkpoints'/(name+'.json')
    mutable('checkpoints/latest.json',dict(checkpoint=str(receipt.relative_to(ROOT)),sha256=sha(receipt),verified=True))
    print('Research checkpoint',name,len(rows),'verified CAS-backed artifacts; live outputs excluded',len(excluded),flush=True)

if __name__=='__main__':main()
