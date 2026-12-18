"""Recover missing publisher CPU metadata from the contemporaneous final checkpoint."""
from v51_common import *
from verify_runtime_v17 import PresentCapture
def main():
    name='AddRef-timing-quiet386-r1';folder=OUT/name;runtime=read(folder/'reports/run/result.json')
    assert runtime['V43'][2]==0x43b0d00d and runtime['quiet_capture_ready_attested']
    checkpoints=sorted((folder/'reports/run').glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1]));last=checkpoints[-1];checkpoint=read(last)
    cpu=checkpoint['effective_cpu_model'];assert cpu['status']=='OBSERVED'and cpu['hz']==40000000 and checkpoint['V43'][2]==0x43b0d00d
    audit=runtime['quiet_capture_audit'];ready=False
    for row in audit:
        phase=row.get('marker',[])
        if row['full_RAM_capture']:
            if ready:assert phase[0]==0x51aab001 and phase[1]==2
            if len(phase)==4 and phase[0]==0x51aab001 and phase[1]==1:ready=True
            assert not(len(phase)==4 and phase[0]==0x51aab001 and phase[1]==3)
    assert ready
    cap=PresentCapture.__new__(PresentCapture);cap.data=(folder/'reports/run/guest-ram.bin').read_bytes();cap.base=int(runtime['kernel_base'],16)
    process=next(p for p in runtime['processes']if p['name'].lower()=='winlogon.exe');cr3=cap.val(int(process['eprocess'],16)+0x18)
    assert cap.physical(0x69000050,cr3)==runtime['quiet_phase_physical']
    journal=folder/'V51REF.BIN';words=struct.unpack('<65536I',journal.read_bytes());assert words[:4]==(0x5101da7a,1536,0,0x5101d00d)
    evidence=dict(runtime_path=str(folder/'reports/run/result.json'),runtime_sha256=sha(folder/'reports/run/result.json'),
        checkpoint_path=str(last),checkpoint_sha256=sha(last),CPU=cpu,
        missing_field_reason='Final summarize(data) replaced the loop CPU field; guest journal and contemporaneous checkpoint were already written',
        raw_runtime_not_rewritten=True,no_measurements_repeated=True,
        capture_free_interval_attested=True,phase_page_same_at_final_capture=True,
        RAM_captures_after_READY_only_at_DONE=True,tiny_poll_bytes=16,
        journal_sha256=sha(journal),samples=1536,functional_errors=0)
    emit('quiet-result-metadata-recovery.json',evidence)
    emit(name+'-result.json',dict(folder=str(folder),journal='V51REF.BIN',journal_sha256=sha(journal),CPU=cpu,
        CPU_provenance=str(last),metadata_recovery_sha256=sha(OUT/'quiet-result-metadata-recovery.json'),
        source_vm=str(PREV/'directdraw-s3-386-r1/vm'),display='s3',CPU_requested='am386-dx40',
        diagnostic_exe_sha256=sha(OUT/'AddRef-timing-lab-r1/U43LAB.EXE'),
        observer_sha256=sha(ROOT/'performance-v49/observer-r2/86Box.exe'),
        final_state=runtime['V43'][:32],bugcheck=runtime['bugcheck'],system_candidate_integrated=False))
    print('Quiet capture interval attested; CPU metadata recovered from final checkpoint; 1536 samples retained',flush=True)
if __name__=='__main__':main()
