# Continuidad NT4 v55

Plazo de esta sesión:2026-12-10 07:23:20UTC. Mantener Performance-R53 yStrict.
Último delta WORK: selected-route-steady386-r2-compact-checkpoint.json,873128bytes,
reconstrucción SHA256 completa yCRC ZIP verificadas. No usar el restaurador v54.

## Antes de ejecutar

Consultar session.json, checkpoints/latest.json y el lock compartido
performance-v53/active-vm.lock. No duplicar coordinadores ni detener emuladores
ajenos. El waiter75565 terminó sin iniciar la ROM por recurso ocupado; su estado
queda en native-fault-frontiers386-r1-resource-wait.json y el resultado explícito
en native-fault-ROM-not-executed.json. No quedan coordinadores propios. No
arrancar nada después del plazo sin nueva sesión. Una continuación debe ser
versionada: los runners v55 rechazan el plazo vencido y no deben usarse como
restauradores ni cambiarse para eludir ese límite.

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
   PrepareWrite-PFN-liveness.json cierra los tres usos de EAX y cada decisión
   unsigned, pero las flags aún alcanzan la excepción del rechazo. Mantener el
   camino original de rechazo o demostrar su contexto completo antes de emitir
   una variante. La máscara de fin de página es distinta y debe conservarse.
5. Sólo después de admisión completa, integrar una variante privada, medir A/B
   deAPI con controles de precisión adecuados ycomprobar estabilidad/persistencia.

## Trabajo ya cerrado: reutilizar

- Procedencia original/adaptada, cuatro selectores originales y ocho stores.
- Bytes residentes completos; v25 evita prefijos yrestaura epílogo PrepareWrite.
- Ocho familias normales y1504estados de oráculo; conservarUNKNOWN ymodelos
  sustituidos. ParaMmCreateMdl usar exclusivamente revisiónr2 conVA deCALL.
- Extensiones completas: native-complete-CFG-extents-r3.json corrige Push a15
  bytes. No usar los14 bytes del antiguo rango como certificación completa.
- final-cohort-resident-binding.json vincula12 rangos,5 redirecciones y51
  ventanas de usuario con la RAM de la cohorte final. No prueba todas las épocas.
- native-architectural-access-frontiers.json distingue accesos SS/DS y fronteras
  de pila. No confundir el target enEBP con unobjeto de pila ni omitir segmentos.
- Cohortes deOS y8historias linealizables. A/A deCAS completo falló precisión;
  no repetir para buscar aprobación. PIT decomponentes pasó su control acotado.
- CAS real953rápidos+1respaldo,169QSIpúblicos; reposo120.006s y59detectores.
- Conteos noabrt no acreditan ausencia de#UD ni retiro nativo.

No emitir variante deCompare64 failure-first sin nueva justificación; no
optimizar prefijos ya puenteados enRAM. No retirar máscara de fin de página
por confundirla con máscara dePFN. No trasladar binarios/layouts/certificados a
Windows2000/XP386. DDRAW sigue secundario, sin repetir campañas aceptadas.
NoStreetChaves. Presupuesto conjunto15GB/reserva25GB/congelación35GB.

## Estado final

Sesión cerrada por plazo; no quedan coordinadores propios. La ROM adicional de fallos no se ejecutó: estado NOT_STARTED_RESOURCE_WINDOW_CLOSED. El recurso permaneció ocupado hasta cerrar su ventana. No se detuvo ningún emulador ajeno; la prueba queda pendiente y no aporta una garantía de recuperación. Ledger final: admission-ledger-r2.json. El próximo trabajo exige nueva autorización de sesión y reutiliza los resultados aceptados.
