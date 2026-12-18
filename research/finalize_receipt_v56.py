"""Seal completed timebox artifacts, after final checkpoint and closure checks."""
from v56_common import *
import psutil


def main():
    session=read(OUT/'session.json');assert deadline_reached()and session['status']=='COMPLETE_TIMEBOX'
    assert not LOCK.exists()
    status=read(OUT/'final-followups-resource-wait.json');assert status['state']not in['WAITING_RESOURCE','STARTING','RUNNING','JOB_COMPLETE']
    lineage=read(OUT/'closure-lineage.json');integrity=read(OUT/'closure-integrity-final.json')
    latest=read(OUT/'checkpoints/latest.json');cp=ROOT/latest['checkpoint'];assert sha(cp)==latest['sha256']
    saved=read(cp);assert not saved['active_unsealed_cohort_folders']
    for row in saved['artifacts']:
        assert sha(ROOT/row['stored_content'])==row['sha256']
        assert sha(ROOT/row['path'])==row['sha256'],('Current source changed after final checkpoint',row['path'])
    ledger=read(OUT/'admission-ledger-final.json');assert ledger['eligible_binary_optimization_set']==[]and ledger['new_integrated']==0
    for disk in lineage['disks']:
        assert sha(WORK/disk['name'])==disk['sha256'],('WORK changed after closure verification',disk['name'])
    assert not LOCK.exists(),'WORK acquired by another task; do not publish an unqualified current-state receipt'
    paths=[ROOT/n for n in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    paths+=[p for p in ROOT.glob('*v56*')if p.is_file()]
    rows=[];excluded=[]
    paths+=[p for p in OUT.rglob('*')if p.is_file()]
    for p in sorted(set(paths)):
        rel=p.relative_to(ROOT)
        if p.is_relative_to(OUT)and 'vm'in p.relative_to(OUT).parts:
            excluded.append(dict(path=str(rel),reason='Private VM assets described by closed run/delta; WORK disks verified separately'));continue
        if p.suffix.lower()=='.img':
            excluded.append(dict(path=str(rel),reason='Raw image bound through verified delta/source manifest'));continue
        rows.append(dict(path=str(rel),bytes=p.stat().st_size,sha256=sha(p)))
    foreign=[]
    for p in psutil.process_iter(['pid','name']):
        if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:foreign.append(dict(PID=p.pid,name=p.info['name']))
    record=dict(created_UTC=utcnow(),status='TIMEBOX_COMPLETE_NOT_ALL_CONTRACTS_ADMITTED',session=session,
        artifacts=rows,excluded_private_VM_files=excluded,final_checkpoint=latest,
        final_checkpoint_CAS_and_current_sources_verified=True,closure_lineage_sha256=sha(OUT/'closure-lineage.json'),
        closure_integrity_sha256=sha(OUT/'closure-integrity-final.json'),admission_ledger_sha256=sha(OUT/'admission-ledger-final.json'),
        latest_working_disk_checkpoint=lineage['latest_working_disk_checkpoint'],latest_working_disk_checkpoint_sha256=lineage['latest_working_disk_checkpoint_sha256'],
        WORK_disks_rehashed_equal_to_verified_delta_at_receipt=True,
        budget=budget(),own_coordinator_terminal=status['state'],own_shared_lock_absent=True,
        remaining_emulators_foreign_and_untouched=foreign,no_automatic_or_future_work_scheduled=True,
        new_admitted=0,new_integrated=0,new_ISOs=0,physical_hardware_not_tested=True)
    target='FINAL-RECEIPT-20261210.json';emit(target,record)
    assert all(sha(ROOT/r['path'])==r['sha256']for r in rows)
    digest=sha(OUT/target);put(OUT/'FINAL-RECEIPT-20261210.sha256.txt',(digest+'  '+target+'\n').encode())
    print('Final receipt verified:',len(rows),'artifacts;SHA256',digest,'; final checkpoint/current sources verified; no own pending work',flush=True)


if __name__=='__main__':main()
