from v57_common import *


def main():
    assert not OUT.exists(),'Preserve an existing session rather than overwrite it'
    OUT.mkdir();budget(8_000_000)
    request=Path(r'C:\Users\user\.codex\attachments\9430fbbc-4f66-407f-93b6-6188f8b7228f\Texto pegado.txt')
    parent_receipt=ROOT/'performance-v56/FINAL-RECEIPT-20261210.json'
    assert sha(parent_receipt)=='9778a762fb7362598bb048318e6931b4079affecce87c98553171c5fb746c64f'
    old=read(parent_receipt)
    for name in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:
        r=next(r for r in old['artifacts']if r['path']==name);assert sha(ROOT/name)==r['sha256']
        put(OUT/('parent-'+name), (ROOT/name).read_bytes())
    emit('session.json',dict(status='ACTIVE',start_UTC='2026-12-10T17:17:50+00:00',deadline_UTC='2026-12-11T01:17:50+00:00',
        close_experiments_UTC='2026-12-11T00:57:50+00:00',timezone='America/Caracas',
        start_local='2026-12-10T13:17:50-04:00',deadline_local='2026-12-10T21:17:50-04:00',duration_seconds=28800,
        request_sha256=sha(request),storage_cap_bytes=15_000_000_000,reserve_bytes=25_000_000_000,
        Performance_R53_unchanged=True,Strict_unchanged=True,ISO_v25_unchanged=True,
        single_WORK_and_shared_lock=True,previous_runner_deadlines_unchanged=True,
        no_accepted_campaign_replay_without_new_hypothesis=True,no_new_game_tests=True))
    put(OUT/'user-request.txt',request.read_bytes())
    emit('parent-receipt-read-verification.json',dict(time_UTC=utcnow(),receipt_sha256=sha(parent_receipt),
        method='python -B verify_sealed_receipt_v56.py before any continuity amendment',
        artifact_rows=2842,passed=True,current_file_mismatches=[],final_checkpoint=old['final_checkpoint'],
        WORK_reconstruction_separate_pending=True,CPU_PIT_Windows_solver_campaigns_not_replayed=True))
    emit('research-queue.json',dict(updated_UTC=utcnow(),continue_after_every_milestone=True,eligible_binary_optimization_set=[],tasks=[
        dict(id='V5701',priority=0,title='Verify parent WORK delta and protected modules before preparation',state='READY'),
        dict(id='V5702',priority=1,title='Execute previously unexecuted paint r3; identify root cause and validate targeted correction',state='READY',depends=['V5701']),
        dict(id='V5703',priority=2,title='Close positive PFN/FLAGS/AddLarge consumers, exception/debug/lifetime contracts',state='READY'),
        dict(id='V5704',priority=3,title='New materially distinct arithmetic/SSA/FLAGS opportunities in selected frequent paths',state='READY'),
        dict(id='V5705',priority=4,title='MDL ownership, lookaside, capacity and error-recovery composition',state='READY'),
        dict(id='V5706',priority=5,title='Predeclared PIT only for qualified new hypotheses; whole-function method with measurable overhead',state='CONDITIONAL'),
        dict(id='V5707',priority=6,title='Private integration and OS regressions only after all admission conditions',state='NO_ADMITTED_CANDIDATE'),
        dict(id='V5708',priority=99,title='Final20min integrity, Spanish report, checkpoint, receipt and continuity',state='QUEUED')]))
    instructions='''# NT4 Performance v57: sesión autónoma autorizada

Aplican instrucciones globales y Descargas. Nueva autorización explícita:
2026-12-10 17:17:50–2026-12-11 01:17:50UTC,13:17:50–21:17:50Caracas del10dic.
Reservar desde00:57:50UTC los últimos20min para cierre. No terminar por un hito.
Mantener performance-v57/session.json, research-queue.json,NEXT-ACTIONS.md,
CURRENT-STATE.md eINTERRUPTIONS.md; checkpoints verificables15–30min y tras hitos.

Prioridad inmediata: diagnóstico de pintura r3 nunca ejecutado; conservar el fallo
v56Paints0/Timer15/Jerrors1 y sus criterios. Identificar causa y validar corrección.
Luego candidatos positivos PFN/LAHF/AddLarge, contratos Interlocked activos, FLAGS,
SSA/aritmética y MDL. LEA compacta sólo por tamaño; no repetir variantes lentas
sin alternativa materialmente distinta. No repetir campañas aceptadas ni el A/A
CAS completo con el método que falló precisión. Reutilizar evidencia v55/v56.

Performance-R53,Strict,ISOv25 y referencias protegidas intactos. No debilitar
permisos,memoria,atomicidad,sincronización,excepciones,depuración orecuperación.
NMI real NT4 es taskgate/TSS/HAL: negativos abstractos misma-pila no instancian esa
ruta. No confundir estado final con arquitectura completa ni transferir binarios,
estructuras,offsets/certificados entre NT4,Windows2000,XP oWindows3.1/286.

Presupuesto conjunto15GB,reserva25GB,sin imágenes nuevas bajo35GB libres.
Una sola WORK performance-v53/DDRAW-debug386-r1/vm; lock compartido
performance-v53/active-vm.lock antes de preparar. No detener emuladores ajenos ni
duplicar coordinadores. Si ocupado avanzar offline. No modificar runners anteriores.
Partir del delta v56CAS-window386-r1 sólo tras CRC/reconstrucción/hash completo.
No sobrescribir WORK divergente ni usar restauradorv54. Integrar sólo tras admisión
completa; nuevaISO sólo si mejoras aceptadas y suficientemente validadas. Sin juegos.
Anexar continuidad sin reescribir prefijos/saltos de línea; preservar exactos los
documentos raíz anteriores en performance-v57/parent-*.md antes de sus cambios.
'''
    (ROOT/'AGENTS.md').write_text(instructions,encoding='utf-8')
    append_bytes(ROOT/'CURRENT-STATE.md','## v57: nueva sesión de ocho horas autorizada',
        'Inicio17:17:50UTC10dic2026,plazo01:17:50UTC11dic; cierre00:57:50UTC. '
        'Recibov56/2842artefactos verifica sin discrepancias antes de actualizarcontinuidad. '
        'Padre guardado enperformance-v57/parent-*.md. PrioridadPNT-r3nunca ejecutado; '
        'reconstrucciónWORK pendiente antes de preparar. Ningúnemuladoractivo observado inicialmente; '
        'una solaWORK/lock,contratos/referencias intactos.')
    put(OUT/'NEXT-ACTIONS.md',b'# Continuidad v57\n\nVerify parent delta and WORK; then execute unstarted paint r3 using versioned v57 runner.\nUse research-queue.json; no duplicate coordinators or old-runner deadline changes.\n')
    print('V57 ACTIVE:17:17:50UTC ->01:17:50UTC; final20min from00:57:50UTC; parent receipt verified, WORK verification next',flush=True)


if __name__=='__main__':main()
