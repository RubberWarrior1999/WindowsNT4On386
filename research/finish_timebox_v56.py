"""Final bookkeeping at the authorized deadline, then checkpoint/receipt/read-only check.

Does not launch an emulator, solver, experiment or future scheduled job.
"""
from v56_common import *
import subprocess


def append_bytes(path,marker,text):
    data=path.read_bytes()
    if marker.encode('utf-8')not in data:
        with path.open('ab')as stream:stream.write(('\n\n'+marker+'\n'+text+'\n').encode('utf-8'))


def main():
    assert deadline_reached(),'Do not mark the timebox complete early'
    assert read(OUT/'session.json')['status']=='CLOSING'
    assert not LOCK.exists()
    coordinator=read(OUT/'final-followups-resource-wait.json')
    assert coordinator['state']=='NOT_STARTED_RESOURCE_WINDOW_CLOSED'
    assert read(OUT/'closure-integrity-final.json')['new_system_patch_integrated']is False
    now=utcnow();session=read(OUT/'session.json');session.update(status='COMPLETE_TIMEBOX',completed_UTC=now,
        completion_condition='AUTHORIZED_DEADLINE_REACHED',no_future_jobs_scheduled=True,
        new_admitted=0,new_integrated=0,new_ISOs=0)
    mutable('session.json',session)
    q=read(OUT/'research-queue.json');q['updated_UTC']=now;q['session_status']='COMPLETE_TIMEBOX'
    for row in q['tasks']:
        if row['id']=='C09':row['status']='COMPLETE_CLOSURE_CHECKS_VERIFIED_FINAL_SEAL'
    mutable('research-queue.json',q)
    append_bytes(ROOT/'AGENTS.md','## v56: ventana terminada',
        'Sesión finalizada al alcanzar16:40:35UTC del10dic2026. No iniciar nuevos trabajos con esta autorización. '
        'Retomar sólo con nueva autorización, desde performance-v56/FINAL-RECEIPT-20261210.json, '
        'NEXT-ACTIONS.md y último deltaCAS verificado; no modificar límites de runners vencidos. '
        'Performance-R53,Strict,ISOv25 y referencias intactos; no candidatos admitidos/integrados.')
    append_bytes(ROOT/'CURRENT-STATE.md','## v56: cierre definitivo por plazo autorizado',
        now+'UTC. Cincohoras autorizadas agotadas;0admisiones/0integración/0ISO. '
        '12136entradasoffline conámbitos,2304PITnuevos,1024CASprivadas pasan;sinmejoraintegrada. '
        'PFNcomponentealto~4ciclos,agregado~2.005;LEA0. NMIrealusa taskgate/TSS, '
        'negativosde misma-pila sóloabstractos;consumidores/fallos/lifetimependientes. '
        'Perfilglobalpintura fallido;diagnósticor3noejecutadoporventana. '
        'WORK coincide con deltaCAS789537B;4módulos/ISO protegidos intactos. '
        'NoVM/coordinadorpropiosni trabajo futuro. Informe/ledger/recibofinal enperformance-v56; '
        'reanudación requiere nuevaautorización yno sobrescribir divergencias.')
    append_bytes(ROOT/'INTERRUPTIONS.md','## v56: finalización por plazo y conservación de pendientes',
        'La ventana termina a16:40:35UTC. Coordinadores propios cerrados; pinturaR3 permaneceNOT_STARTED_RESOURCE_WINDOW_CLOSED. '
        'Se conservaron negativos,UNKNOWN,correccionesNMI y copias exactas de continuidad. '
        'Sin nuevas tareas programadas ni procesos ajenos modificados; cierre por plazo, no por cumplimiento integral del proyecto.')
    append_bytes(OUT/'NEXT-ACTIONS.md','## Estado final de esta autorización',
        'COMPLETE_TIMEBOX. No continuar automáticamente después del plazo. '
        'Prioridades para una nueva sesión:continuidadNMI/TSS/depuración delPFNpositivo; '
        'método de funcióncompleta tras admisión;diagnósticoPNT-R3 pendiente;propiedad/COW/SEH deMDL. '
        'Conservar sinreplay losbancosaceptados;mantenerbloqueadosloscandidatosnoadmitidos.')
    report=OUT/'INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md';s=report.read_text(encoding='utf-8')
    s=s.replace('**Investigación cerrada; sellado de la sesión en curso.**','**Sesión cerrada por agotamiento de la ventana autorizada.**')
    s=s.replace(', disponible al sellar la ventana.','.')
    report.write_text(s,encoding='utf-8')
    for args in[['checkpoint_research_v56.py','final-timebox-complete'],['finalize_receipt_v56.py'],['verify_sealed_receipt_v56.py']]:
        result=subprocess.run([sys.executable,'-B']+args,cwd=ROOT)
        assert result.returncode==0,('Finalization step failed; preserve outputs and review, do not replay experiments',args,result.returncode)
    print('V56 timebox closed and receipt independently read-verified; no own pending jobs',flush=True)


if __name__=='__main__':main()
