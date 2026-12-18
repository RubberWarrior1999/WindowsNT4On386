# Frecuencia de rutas durante la regresión gráfica v57

Análisis nuevo de una cohorte cerrada y aceptada; no se volvió a ejecutar. Las fases 32–34 corresponden a tres ciclos propios de ventana/pintura/temporizador. Los conteos incluyen todos los hilos de la VM durante cada intervalo etiquetado. La fase 0 queda sin ámbito.

| Frontera | Ciclo 0 | Ciclo 1 | Ciclo 2 | DIB | Total de cohorte, incl. fase 0 |
|---|---:|---:|---:|---:|---:|
| ExInterlockedAddLargeInteger | 0 | 0 | 0 | 0 | 5905 |
| ExInterlockedCompareExchange64 | 16 | 6 | 6 | 0 | 65420 |
| ExInterlockedPopEntrySList | 12 | 9 | 7 | 4 | 32414 |
| ExInterlockedPushEntrySList | 14 | 9 | 7 | 4 | 29594 |
| PrepareWrite-adaptation | 3493 | 3130 | 3126 | 125 | 210152 |
| InterlockedCompareExchange-selected-compatible-body | 0 | 0 | 0 | 1 | 835 |
| InterlockedDecrement-selected-compatible-body | 625 | 533 | 531 | 20 | 29097 |
| InterlockedExchange-selected-compatible-body | 65 | 65 | 65 | 2 | 3732 |
| InterlockedExchangeAdd-selected-compatible-body | 0 | 0 | 0 | 0 | 0 |
| InterlockedIncrement-selected-compatible-body | 173 | 137 | 135 | 17 | 14964 |
| Private-fast-PFN-mask-window | 0 | 0 | 0 | 1 | 857 |

PrepareWrite: **9749 entradas en 2.908099250 segundos del modelo** durante los tres ciclos, 3352.362 entradas por segundo. La frecuencia favorece cerrar sus contratos antes de invertir en ramas no observadas en estos intervalos.

AddLarge y la ventana PFN privada no registraron entradas durante los tres ciclos; sí tienen actividad fuera de esas fases. No se afirma que sean inútiles para otras cargas. La ventana PFN tiene una entrada durante el DIB. Las cinco entradas de prefijo omitidas siguen en cero; los cuerpos escalares seleccionados se muestran por separado.

Los conteos de exportación y cuerpo coinciden para las cuatro rutas nativas. No se suman entre sí. En fase 0, el filtro de la frontera estable de PrepareWrite excluyó una instrucción por bytes distintos; las entradas superan en uno los matches de esa frontera. Es consistente con el gancho heredado que se restaura al activarse, pero no hay bytes por evento de mismatch para identificarlo de forma concluyente. No hay mismatches en las fases gráficas/DIB. No se presenta el contador como certificado de finalización de todas las llamadas.

El cálculo 9749 × 51 = 497199 ciclos es sólo una previsión condicionada por elegibilidad, caché y costes de despliegue; no es una mejora medida de Windows ni un límite superior garantizado.

[Datos, tasas por fase y hashes](GUI-active-route-frequency.json) · [Regresión funcional aceptada](paint-regression386-r1-analysis.json)
