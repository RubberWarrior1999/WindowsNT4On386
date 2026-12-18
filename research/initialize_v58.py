from v58_common import *


def main():
    assert not OUT.exists(),'Resume an existing v58 session instead of duplicating it'
    receipt=PARENT/'FINAL-RECEIPT-20261211.json'
    assert sha(receipt)=='38cf931497821faa51f1f040e32c99606bff722035b26e3fe432cee1eb52e1b8'
    parent_receipt=read(receipt);OUT.mkdir();budget(16_000_000)
    request=Path(r'C:\Users\user\.codex\attachments\a346a9ad-c2d0-4509-afd9-bb3faadd4d5c\Texto pegado.txt')
    start=datetime.fromisoformat('2026-12-11T02:28:49+00:00');deadline=start+timedelta(hours=8);closing=deadline-timedelta(minutes=30)
    emit('session.json',dict(status='ACTIVE',start_UTC=start.isoformat(),deadline_UTC=deadline.isoformat(),
        close_experiments_UTC=closing.isoformat(),latest_native_start_UTC=(closing-timedelta(minutes=20)).isoformat(),
        timezone='America/Caracas',start_local='2026-12-10T22:28:49-04:00',deadline_local='2026-12-11T06:28:49-04:00',
        closing_local='2026-12-11T05:58:49-04:00',duration_seconds=28800,request_sha256=sha(request),
        parent_receipt_sha256=sha(receipt),storage_cap_bytes=15_000_000_000,reserve_bytes=25_000_000_000,
        Performance_R53_unchanged=True,Strict_unchanged=True,ISO_v25_unchanged=True,
        single_WORK_and_shared_lock=True,previous_runner_deadlines_unchanged=True,
        no_accepted_campaign_replay_without_new_obligation=True,no_new_game_tests=True,
        WORK_preparation_requires_verified_parent_resumption=True))
    put(OUT/'user-request.txt',request.read_bytes())
    for name in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:
        expected=next(r for r in parent_receipt['artifacts']if r['path']==name)
        assert sha(ROOT/name)==expected['sha256'],('Current continuity divergence must be preserved',name)
        put(OUT/('parent-'+name),(ROOT/name).read_bytes())
    emit('research-queue.json',dict(updated_UTC=utcnow(),continue_after_milestone=True,eligible_binary_optimization_set=[],tasks=[
        dict(id='V5801',priority=0,title='Verify v57 receipt2454artifacts, references and exact WORK delta',state='READY'),
        dict(id='V5802',priority=1,title='ENTER20 actual386 prologue/fault/segment/flag/consumer recovery contracts',state='READY'),
        dict(id='V5803',priority=2,title='Zero23 lower-risk alternative, necessary consumers and bounded admission',state='READY'),
        dict(id='V5804',priority=3,title='AddLarge POP43/49 exception and frame representation, preserve measured banks',state='READY'),
        dict(id='V5805',priority=4,title='PFN346 preferred layout and340 alternative, preserve UNKNOWN and data trace proof',state='READY'),
        dict(id='V5806',priority=5,title='MDL identity failure reasons and qualified generation/provider observations',state='READY'),
        dict(id='V5807',priority=6,title='Active-path SSA/FLAGS/boolean arithmetic opportunities and Pareto selection',state='READY'),
        dict(id='V5808',priority=7,title='Private reversible NT4 integration and whole-system regressions only after admission',state='NO_ADMITTED_CANDIDATE'),
        dict(id='V5809',priority=99,title='Final30min integrity, Spanish report, checkpoint and receipt',state='QUEUED')]))
    put(OUT/'NEXT-ACTIONS.md',b'# Continuidad v58\n\nVerify parent v57 first, then close ENTER20 contracts and retain zero23 as alternative.\nUse the persistent queue; no prior runner deadline changes, no accepted campaign replay without a new obligation.\n')
    append_bytes(ROOT/'AGENTS.md','## NT4 Performance v58: nueva autorizacion nocturna de ocho horas',
        'Esta nueva peticion autoriza02:28:49UTC11dic2026 a10:28:49UTC11dic (22:28:49Caracas10dic a06:28:49Caracas11dic). '
        'Reservar desde09:58:49UTC los ultimos30min para cierre; ultimo inicio nativo planificado09:38:49UTC. '
        'La ventana v57 ya cerrada no se reutiliza ni se modifican sus runners. Estado nuevo performance-v58/session.json y research-queue.json; prioridad ENTER20, zero23 disponible si satisface antes admision. '
        'Verificar recibo v57 y WORK antes de preparar VM. Una sola WORK y lock compartido,15GB/reserva25GB/sin imagenes bajo35GB libres; no procesos ajenos ni duplicar coordinadores. '
        'Conservar R53/Strict/ISOv25/referencias; pasos y estados intermedios distintos permitidos si continuidad/garantias se prueban. '
        'No forzar integracion ni repetir PIT aceptado; codigo/modelos nuevos privados y versionados. Checkpoints15-30min y despues de hitos, negativos/UNKNOWN/censura preservados. '
        'Anexar continuidad sin reescribir los prefijos actuales. Copias exactas padre enperformance-v58/parent-*.md. Continuar otra tarea viable tras cada hito hasta el plazo; no final por experimento o informe intermedio.')
    append_bytes(ROOT/'CURRENT-STATE.md','## v58 inicio autorizado '+utcnow(),
        'Sesion02:28:49UTC a10:28:49UTC11dic2026; cierre desde09:58:49UTC. Recibo v57SHA38cf931497821faa51f1f040e32c99606bff722035b26e3fe432cee1eb52e1b8 identificado, documentos padre copiados exactos. '
        'Verificacion completa2454artefactos/deltaWORK/referencias pendiente antes de preparar VM. Prioridad ENTER20 y zero23, sin repetir bancos aceptados ni relajar contratos.')
    print('V58 ACTIVE02:28:49-to10:28:49UTC; final30min09:58:49UTC. Parent files frozen; resumption verification next.',flush=True)


if __name__=='__main__':main()
