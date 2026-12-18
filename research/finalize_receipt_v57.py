"""Seal the actual completed timebox; never mark pending research admitted."""
from v57_common import *
import psutil


def main():
    session=read(OUT/'session.json');assert deadline_reached()and session['status']=='COMPLETE_TIMEBOX'
    assert not LOCK.exists()
    for path in OUT.glob('*-resource-wait*.json'):
        assert read(path)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],path
    integrity=read(OUT/'closure-integrity-final.json')
    work_checkpoint=ROOT/integrity['latest_working_disk_checkpoint']
    assert sha(work_checkpoint)==integrity['latest_working_disk_checkpoint_sha256']
    work_record=read(work_checkpoint)
    assert sha(ROOT/work_record['archive'])==integrity['archive_sha256']==work_record['archive_sha256']
    for reference in integrity['protected_references_and_sources']:
        path=Path(reference['path']);path=path if path.is_absolute()else ROOT/path
        assert sha(path)==reference['sha256'],('Protected reference changed after closure',str(path))
    latest=read(OUT/'checkpoints/latest.json');cp=ROOT/latest['checkpoint'];assert sha(cp)==latest['sha256']
    saved=read(cp);assert saved['timebox_checkpoint_is_final']and not saved['active_unsealed_cohort_folders']
    for row in saved['artifacts']:
        assert sha(ROOT/row['stored_content'])==row['sha256']
        assert sha(ROOT/row['path'])==row['sha256'],('Source changed after final checkpoint',row['path'])
    for disk in integrity['disks']:assert sha(WORK/disk['name'])==disk['sha256']
    assert not LOCK.exists()
    ledger=read(OUT/'admission-ledger-final.json');assert ledger['eligible_binary_optimization_set']==[]and ledger['new_integrated']==0
    paths=[ROOT/n for n in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    paths += [p for p in ROOT.glob('*v57*')if p.is_file()]
    paths += [p for p in OUT.rglob('*')if p.is_file()]
    rows=[];excluded=[]
    for path in sorted(set(paths)):
        rel=path.relative_to(ROOT)
        if path.is_relative_to(OUT)and 'vm'in path.relative_to(OUT).parts:
            excluded.append(dict(path=str(rel),reason='Private VM assets bound through closed run/delta; WORK verified separately'));continue
        if path.suffix.lower()=='.img':
            excluded.append(dict(path=str(rel),reason='Raw disks described by verified delta/source manifest'));continue
        rows.append(dict(path=str(rel),bytes=path.stat().st_size,sha256=sha(path)))
    foreign=[]
    for process in psutil.process_iter(['pid','name']):
        if(process.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:
            foreign.append(dict(PID=process.pid,name=process.info['name']))
    receipt=dict(created_UTC=utcnow(),status='TIMEBOX_COMPLETE_NOT_ALL_CONTRACTS_ADMITTED',session=session,
        artifacts=rows,excluded_private_VM_files=excluded,final_checkpoint=latest,
        final_checkpoint_CAS_and_current_sources_verified=True,
        closure_integrity_sha256=sha(OUT/'closure-integrity-final.json'),
        admission_ledger_sha256=sha(OUT/'admission-ledger-final.json'),
        report_sha256=sha(OUT/'INFORME-v57-ES.md'),
        latest_working_disk_checkpoint=integrity['latest_working_disk_checkpoint'],
        latest_working_disk_checkpoint_sha256=integrity['latest_working_disk_checkpoint_sha256'],
        WORK_disks_rehashed_equal_to_verified_delta_at_receipt=True,budget=budget(),
        protected_reference_and_source_hashes_rechecked_at_receipt=True,
        own_shared_lock_absent=True,remaining_emulators_foreign_and_untouched=foreign,
        no_automatic_or_future_work_scheduled=True,new_admitted=0,new_integrated=0,new_ISOs=0,
        physical_hardware_not_tested=True)
    name='FINAL-RECEIPT-20261211.json';emit(name,receipt)
    assert all(sha(ROOT/r['path'])==r['sha256']for r in rows)
    digest=sha(OUT/name);put(OUT/'FINAL-RECEIPT-20261211.sha256.txt',(digest+'  '+name+'\n').encode())
    print('Final receipt:',len(rows),'artifacts, SHA256',digest,';timebox complete, pending contracts retained',flush=True)


if __name__=='__main__':main()
