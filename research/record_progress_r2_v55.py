"""Update continuity after the accepted bounded steady cohort, without rerunning it."""
from v55_common import *

q=read(OUT/'research-queue.json');q['updated_UTC']=utcnow()
changes={
 'I03':('8_NORMAL_FAMILIES_CLOSED_FAULT_DEBUG_LIFETIME_SEPARATE',['native-contracts/ExInterlockedCompareExchange64-UP-normal-r3-regions.json','MDL/MmCreateMdl-preallocated-contract-r2-VA.json']),
 'I04':('SELECTED_FAST_CAS_AND_120_SECOND_IDLE_MEASURED',['selected-route-steady386-r2-predicate-analysis.json','steady-idle-impact-bound.json','observer-counter-and-UD-semantics.json']),
 'I05':('MDL_FULL_ULONG_AND_PREALLOCATED_NORMAL_CLOSED_LIFETIME_SEH_TRANSITIVE_OPEN',['MDL/active-allocation-lifetime-contracts.json','MDL/MmSizeOfMdl-full-ULONG-domain.json','MDL/MmCreateMdl-preallocated-independent-oracle.json']),
 'I07':('NOT_ADMITTED_NO_NEW_SYSTEM_INTEGRATION',['native-components/PIT-components386-r1-analysis.json']),
 'I08':('METHODS_SHARED_FINAL_REPORT_IN_PREPARATION',['shared-methods-capsule-receipt.json','INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md'])}
for task in q['tasks']:
    if task['id']in changes:
        task['status'],task['current_evidence']=changes[task['id']]
q['latest_disk_checkpoint']='selected-route-steady386-r2-compact-checkpoint.json'
mutable('research-queue.json',q)
note='''
## v55: reposo y CAS rápido medidos; cierre de contratos en curso

selected-route-steady386-r2 terminó normalmente. El coordinador72481 quedó cerrado;
no hay una VM NT4 propia activa. Último delta válido873128bytes, reconstrucción
SHA256 completa y CRC ZIP verificados. Cache durante120.006s:59entradas positivas,
0.491642/s; cota de ahorro aislado29.4989ciclos/s, no ahorro integrado.
CAS:953commits rápidos,1respaldo completo,169consultas QSI públicas. Compare64:
65356éxitos y0mismatch observados. No repetir esta cohorte aceptada.

Ocho familias con relación normal,1504estados de oráculo. El contrato preasignado
MDL r2 usa VA real delCALL; el modelo relativo previo se conserva no cualificado.
Ningún parche admitido/integrado. El observador distingue ausencia deabrt yretiro:
una entrega síncrona de#UD puede acabar sinabrt. No llamar nativo alCMPXCHG asistido.

Una ROM privada de diez fallos de datos usa copias nativas y no toca discos NT4;
queda fuera del contrato de datos residentes. Su primer preflight encontró un
86Box ajenoPID18476. Sólo existe un nuevo waiter75565, hasta07:05UTC, sin detener
ni modificar ese emulador. Consultar native-fault-frontiers386-r1-resource-wait.json.
Sesión original continúa hasta07:23:20UTC. Informe yNEXT-ACTIONS actualizados.
'''
with (ROOT/'CURRENT-STATE.md').open('a',encoding='utf-8')as f:f.write(note)
with (ROOT/'INTERRUPTIONS.md').open('a',encoding='utf-8')as f:
    f.write('\n## v55: recuperación del reposo y disponibilidad final\n\nLa revisión120s terminó correctamente sin ampliar watchdog. Se cerró el coordinador72481 y el delta873128bytes. La ROM adicional de fallos no pudo iniciar en su primer preflight por86Box ajenoPID18476; no es rechazo de aprobación. Un único waiter de sesión espera hasta07:05UTC y no muta procesos ajenos. Último checkpoint de discos: selected-route-steady386-r2.\n')
(OUT/'NEXT-ACTIONS.md').write_text('''# Continuidad NT4 v55

Plazo de esta sesión:2026-12-10 07:23:20UTC. Mantener Performance-R53 yStrict.
Último delta WORK: selected-route-steady386-r2-compact-checkpoint.json,873128bytes,
reconstrucción SHA256 completa yCRC ZIP verificadas. No usar el restaurador v54.

## Antes de ejecutar

Consultar session.json, checkpoints/latest.json y el lock compartido
performance-v53/active-vm.lock. No duplicar coordinadores ni detener emuladores
ajenos. El único waiter final de sesión es75565; su estado queda en
native-fault-frontiers386-r1-resource-wait.json. No duplicarlo ni repetir su ROM
automáticamente si falla. No arrancar nada después del plazo sin nueva sesión.

## Obligaciones pendientes por orden

1. Cerrar o delimitar excepción/depuración/vida útil de un dominio real de las
   rutas activas. Las diferencias watchpoint cache0→1 yAddLarge2→1 bloquean la
   sustitución incondicional. Un dominio R53 más acotado requiere continuidad
   probada de consumidores/versiones, sin ampliar el contrato por inferencia.
2. Para cache positivo: demostrar cierre de todos los productores/escritores,
   publicación yCPU fija, aliases yvida útil. No deducirlo de una época residente.
3. Para AddLarge: analizar consumidores del argumento y depuración/fallos de la
   lectura eliminada. Relación normal y4ciclos aislados no cierran admisión.
4. Para memoria: componer MmAccessFault/PFN ytodos los bordes SEH relevantes;
   documentar propiedad por generación, pin/unpin ycapacidad real delMDL.
5. Sólo después de admisión completa, integrar una variante privada, medir A/B
   deAPI con controles de precisión adecuados ycomprobar estabilidad/persistencia.

## Trabajo ya cerrado: reutilizar

- Procedencia original/adaptada, cuatro selectores originales y ocho stores.
- Bytes residentes completos; v25 evita prefijos yrestaura epílogo PrepareWrite.
- Ocho familias normales y1504estados de oráculo; conservarUNKNOWN ymodelos
  sustituidos. ParaMmCreateMdl usar exclusivamente revisiónr2 conVA deCALL.
- Cohortes deOS y8historias linealizables. A/A deCAS completo falló precisión;
  no repetir para buscar aprobación. PIT decomponentes pasó su control acotado.
- CAS real953rápidos+1respaldo,169QSIpúblicos; reposo120.006s y59detectores.
- Conteos noabrt no acreditan ausencia de#UD ni retiro nativo.

No emitir variante deCompare64 failure-first sin nueva justificación; no
optimizar prefijos ya puenteados enRAM. No retirar máscara de fin de página
por confundirla con máscara dePFN. No trasladar binarios/layouts/certificados a
Windows2000/XP386. DDRAW sigue secundario, sin repetir campañas aceptadas.
NoStreetChaves. Presupuesto conjunto15GB/reserva25GB/congelación35GB.
''',encoding='utf-8')
print('Continuity updated; accepted steady cohort and current fault waiter recorded')
