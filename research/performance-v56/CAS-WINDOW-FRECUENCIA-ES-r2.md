# Frecuencia directa de las ventanas CAS y LEA

Referencia sin candidato,1024llamadas privadas:512coincidencias(fase27),512mismatches(fase28). Todas las comprobaciones funcionales pasan. Kernel/bytes de cada hit atestiguados; fallos y mismatches de bytes0 en ambas fases.

| Ventana | Fase0:arranque/fondo | Fase27 | Fase28 |
|---|---:|---:|---:|
| Private-fast-PFN-mask-window | 855 | 512 | 512 |
| Private-fast-PFN-subtraction | 855 | 512 | 512 |
| Private-fast-PFN-high-range-CMP | 855 | 512 | 512 |
| Private-fast-PFN-low-range-CMP | 0 | 0 | 0 |
| PrepareWrite-context-second-LEA-window | 201365 | 0 | 0 |

Las tres ventanas PFN son recorridas512veces porfase; no se suman como1536llamadas. La comparación baja tiene0hits en todoesteperfil, mientrasLEA se observa201365veces durantefase0 y0enlasfases privadas. EsaLEAfrecuente no mejora ciclos enPIT.

TrasAND, SUB100000h/CMP1F00000h yJB haciaFA1A0 distinguen el camino alto válido. Los conteos512comparaciones/512commits/0comparacionesbajas porfase concuerdan conPFN en[100000h,2000000h). No se capturó un PTE o PFN físico porhit y no se extiende esa distribución aotrascargas.

El componentePITalto válido ronda4ciclos, frente~2delosotrosestratos. La coincidencia de clase conecta dos capas de evidencia; no convierte el componente en una medida de ahorro de toda la función. Los layouts, guardas, interrupciones y consumidores siguen pendientes, incluida la continuidad NMI por la taskgate/TSS realmente seleccionadas. El negativo abstracto de misma-pila no instancia esa ruta; ver native-NMI/ALCANCE-Y-CORRECCION-ES.md.

Fasesguest27/28:0.015/0.0s conrelojgrueso; no constituyen mediciónAB, tasauniversal ni ahorro integrado. La ausencia de buckets para los sitios instrumentados se registra explícitamente como0; el observador no desbordó. VerJSON/análisiscompleto paraCPL, fasesyhashes.

Revisión de alcance, sin replay. Documento anterior SHA256:e634e404c85edf68af3e20520115d9fe62b1b921460d6001e48348ba8da77aaf
