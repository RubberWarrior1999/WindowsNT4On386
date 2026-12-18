from v58_common import *

def main():
    marker='## v58 ENTER contracts and metadata reader '+utcnow()[:16]
    body=('Padre2454/WORK3/referencias verificados; banco ENTER SS/reinicio preparado8casos, sin NT4discos ni PIT. '
          'Coordinador ENTER-semantics-resource-wait propioPID25920 espera86Boxajeno14132 sin tocarlo. '
          'Preflightv58 registra solo en v58; originalbuilder archivado con hash previo, ROM intacta. '
          'Metadatos MISC corregidos por lector nuevo: UnicodeBYTE0, reserved003a00, ASCII exe\\ntoskrnl.dbg; '
          'v57inmutable. Presencia deDBG/compatibilidadunwind no inferida. Preparar TF ENTER20 propio, '
          'reutilizar controles y referenciazero23 anteriores por hash. No candidato admitido ni integrado.')
    append_bytes(ROOT/'CURRENT-STATE.md',marker,body)
    append_bytes(OUT/'NEXT-ACTIONS.md',marker,'Continuar ENTER20 fault/restart y TF NT4; mientras recurso ocupado, contratos/offline/MDL; no duplicar coordinadores.')
    q=read(OUT/'research-queue.json');q['updated_UTC']=utcnow();q['tasks'][1]['state']='SS_BANK_PREPARED_WAITING_FOREIGN_VM_AND_OFFLINE_CONTRACTS'
    mutable('research-queue.json',q)
    emit('contract-progress-0250.json',dict(time_UTC=utcnow(),metadata_correction_sha256=sha(OUT/'context-enter20/PE-debug-metadata-reader-correction.json'),
        ENTER_plan_sha256=sha(OUT/'ENTER-semantics/predeclared.json'),original_builder_sha256=sha(OUT/'ENTER-semantics/build-source-original.py'),
        runtime_source_sha256=sha(ROOT/'ENTER_semantics_ROM_v58.py'),runtime_only_change='v57 preflight writer replaced by v58-only writer; ROM untouched',
        coordinator_snapshot=read(OUT/'ENTER-semantics-resource-wait.json'),no_admission=True))
    print('v58 progress saved; parent immutable; resource wait not exclusive work',flush=True)

if __name__=='__main__':main()
