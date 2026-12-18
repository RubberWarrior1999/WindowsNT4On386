"""Seal the authorized timebox after its deadline; unresolved contracts remain unresolved."""
from v55_common import *
import psutil,subprocess

def main():
    assert deadline_reached(),'Never end the explicit five-hour session early'
    assert not LOCK.exists(),'An own VM/coordinator still owns WORK'
    waiter=read(OUT/'native-fault-frontiers386-r1-resource-wait.json')
    assert waiter['state']not in['WAITING_RESOURCE','STARTING','RUNNING']
    if 'process_birth'in waiter:
        try:
            p=psutil.Process(waiter['PID']);assert p.create_time()!=waiter['process_birth'],'Own waiter still running'
        except psutil.NoSuchProcess:pass
    fault_path=OUT/'native-fault-frontiers386-r1-fault-analysis.json'
    fault=read(fault_path)if fault_path.exists()else None
    if fault:
        fault_text=f"La ROM de fallos cerró {fault['records_completed']} casos; coincidencia de fronteras y endpoints locales: {fault['all_local_frontiers_and_normal_endpoints_match']}. Se preservan registros completos y discrepancias. Su dominio sigue siendo CPU-model/buffers propios, fuera del contrato API de memoria residente."
    else:
        fault_text=f"La ROM adicional de fallos no se ejecutó: estado {waiter['state']}. El recurso permaneció ocupado hasta cerrar su ventana. No se detuvo ningún emulador ajeno; la prueba queda pendiente y no aporta una garantía de recuperación."
    report=OUT/'INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md'
    with report.open('a',encoding='utf-8')as stream:
        stream.write('\n## Cierre de la sesión autorizada\n\n'+utcnow()+' UTC. Plazo de cinco horas cumplido. '+fault_text+'\n\n')
        stream.write('El ledger final es admission-ledger-r2.json: ocho familias normales y siete decisiones focalizadas; cero nuevas admisiones, integraciones o ISO promovidas. Integridad y almacenamiento finales: closure-integrity-final.json. La sesión termina por su plazo; las obligaciones abiertas permanecen en NEXT-ACTIONS.md.\n')
    session=read(OUT/'session.json');session.update(status='COMPLETE_TIMEBOX',completed_UTC=utcnow(),
        all_research_contracts_closed=False,new_system_admissions=0,deadline_respected=True)
    mutable('session.json',session)
    q=read(OUT/'research-queue.json');q.update(updated_UTC=utcnow(),session_status='COMPLETE_TIMEBOX',
        latest_layer_decisions='admission-ledger-r2.json',fault_ROM_state=waiter['state'],
        no_work_scheduled_after_session=True)
    for task in q['tasks']:
        if task['id']=='I08':task.update(status='REPORT_AND_METHODS_SAVED',current_evidence=['INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md','shared-methods-final-receipt.json'])
    mutable('research-queue.json',q)
    summary='\n## Cierre definitivo v55 por plazo de cinco horas\n\n'+utcnow()+' UTC. '+fault_text+'\n\nSin VM NT4 propia ni coordinador activo. Último delta válido selected-route-steady386-r2,873128bytes; no restaurar con preparador v54. Ocho familias normales, siete decisiones focalizadas,1504estados de oráculo, cero admisiones o integración nuevas. Reporte: performance-v55/INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md. Reanudar sólo con nueva autorización; pendientes concretos en NEXT-ACTIONS.md y ledger r2.\n'
    with(ROOT/'CURRENT-STATE.md').open('a',encoding='utf-8')as stream:stream.write(summary)
    with(ROOT/'INTERRUPTIONS.md').open('a',encoding='utf-8')as stream:stream.write('\n## Cierre v55\n\n'+fault_text+' Último delta válido: selected-route-steady386-r2. Sesión finalizada por plazo, sin automatización ni trabajos posteriores programados.\n')
    with(OUT/'NEXT-ACTIONS.md').open('a',encoding='utf-8')as stream:
        stream.write('\n## Estado final\n\nSesión cerrada por plazo; no quedan coordinadores propios. '+fault_text+' Ledger final: admission-ledger-r2.json. El próximo trabajo exige nueva autorización de sesión y reutiliza los resultados aceptados.\n')
    subprocess.run([sys.executable,'-B','verify_closure_integrity_v55.py','closure-integrity-final.json'],cwd=ROOT,check=True)
    subprocess.run([sys.executable,'-B','checkpoint_research_r2_v55.py','final-timebox-closure'],cwd=ROOT,check=True)
    paths=[p for p in OUT.rglob('*')if p.is_file()and'checkpoints'not in p.relative_to(OUT).parts]
    paths += [p for p in ROOT.glob('*v55*')if p.is_file()]
    paths += [ROOT/n for n in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']]
    for name in ['shared-methods-capsule-receipt.json','shared-methods-capsule-r2-receipt.json','shared-methods-final-receipt.json']:
        record=read(OUT/name);path=Path(record['path']);assert sha(path)==record['sha256'];paths.append(path)
    artifacts=[]
    for path in sorted(set(paths)):
        artifacts.append(dict(path=str(path.relative_to(ROOT))if path.is_relative_to(ROOT)else str(path),bytes=path.stat().st_size,sha256=sha(path)))
    latest=read(OUT/'checkpoints/latest.json')
    assert sha(ROOT/latest['checkpoint'])==latest['sha256']
    receipt=dict(created_UTC=utcnow(),status='TIMEBOX_COMPLETE_NOT_ALL_CONTRACTS_ADMITTED',session=session,
        report=str(report.relative_to(ROOT)),report_sha256=sha(report),artifacts=artifacts,
        final_checkpoint=latest,latest_working_disk_checkpoint='performance-v55/selected-route-steady386-r2-compact-checkpoint.json',
        latest_working_disk_checkpoint_sha256=sha(OUT/'selected-route-steady386-r2-compact-checkpoint.json'),
        final_integrity_sha256=sha(OUT/'closure-integrity-final.json'),storage=budget(2_000_000),
        fault_ROM_state=waiter['state'],fault_ROM_analyzed=fault is not None,
        newly_integrated_system_candidates=0,ISO_promoted=False,Strict_contract_changed=False,
        negative_unknown_censored_and_superseded_models_preserved=True,
        own_VM_or_coordinator_active=False,foreign_processes_not_modified=True,
        no_automation_or_post_session_jobs=True,admission_ledger='admission-ledger-r2.json')
    emit('FINAL-RECEIPT-20261210.json',receipt)
    final=OUT/'FINAL-RECEIPT-20261210.json';assert read(final)['report_sha256']==sha(report)
    print('Final receipt sealed:',len(artifacts),'artifact hashes;',final.name,';0 new system admissions',flush=True)

if __name__=='__main__':main()
