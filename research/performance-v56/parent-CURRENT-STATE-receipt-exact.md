# NT4 Performance v55 — auditoría activa de Interlocked y sistema386

Actualizado: 2026-12-10. Límite de crecimiento autorizado: **15 GB decimales**.
Se mantiene una reserva de 25 GB y se suspenden imágenes/capturas extensas por
debajo de 35 GB libres. Una sola VM privada; discos históricos y evidencias intactos.
Se leyeron las instrucciones globales de `C:\Users\user\.codex\AGENTS.md`.

## Continuación activa del 2026-12-10

### Sesión autónoma de sistema: prioridad vigente

Petición nueva: cinco horas centradas en Interlocked, contratos arquitectónicos,
asistencia de instrucciones y rendimiento general del sistema, desde
2026-12-10 02:23:20 UTC hasta 07:23:20 UTC (03:23:20 de Caracas).
No concluir por un hito intermedio; seleccionar la siguiente tarea viable.
La cola persistente está en `performance-v55/research-queue.json` y el plazo en
`performance-v55/session.json`. Las reglas de sesiones prolongadas están activas
por petición expresa. Las instrucciones de sesión se guardaron en AGENTS.md local.

La prioridad afinada por el usuario es la procedencia, contrato y frecuencia de
las rutas Interlocked de respaldo realmente seleccionadas. Se recuperaron los
kernels UP/MP originales y NTDLL por hashes completos desde datos retenidos en
la ISO v25, sin restaurar una ISO ni cambiarla. Seis cuerpos nativos de respaldo
son idénticos a la fuente original NT4. La captura v54 muestra saltos posteriores
a la inicialización hacia SList y CompareExchange64 nativos UP.

Hay siete relaciones normales nuevas demostradas sobre bytes decodificados y
1.120 estados comprobados con un motor independiente. Esto no certifica todavía
ejecución NT4/386, fallos, sincronización global o integración. La ruta de éxito
CompareExchange64 conservó dos UNKNOWN por timeout del solver. Un método nuevo
por 48 bytes de regiones disjuntas y un lema independiente de direcciones cerró
los tres caminos normales, sin borrar esos UNKNOWN. El supuesto inicial de retorno EAX en
SListPush era incorrecto y se corrigió, preservando SAT y el fallo del oráculo.

El observador agregado pasó fixtures host y control ROM: 17 registros iguales
a la referencia. La auditoría estática
terminó normalmente: 642 módulos PE x86, 270 exportaciones relacionadas y 1385
sitios de instrucciones posteriores al 386 candidatos del decodificador estático.
El censo no equivale a ejecución dinámica. El lock propio quedó liberado.
El preflight detectó otro 86Box (PID 3664) y evitó iniciar mientras estuvo
ocupado. Después quedó libre sin detenerlo y se ejecutó la primera cohorte.
Terminó con seis fases OS completas y un error del arnés: WaitAll retornó3,
dentro del rango de éxito documentado; el arnés exigía0. Sus 26 filas y delta
de 877540 bytes están preservados y reconstruidos/verificados. No se atribuye
ese falso negativo a NT4 o Interlocked. No se alcanzó A/A ni se guardó historia.
La cohorte r2 ejecuta sólo concurrencia y A/A pendientes, añade comprobaciones
individuales de estado/exitcode de hilos y conserva el criterio temporal original.
No repetir las seis fases OS completadas. La VM r2 usa el mismo juego privado
y mantiene el coordinador. No iniciar otra hasta cerrar su delta.
La primera captura registró 67537 entradas Compare64 nativo UP, 33327 PopSList,
30460 PushSList y 30087 al detector añadido; incluye arranque y fases, no es tasa
global representativa ni retorno de función certificado. Ocho eventos confirmaron
las cuatro redirecciones de inicialización originales NT4.
No inferir ausencia de procesos a partir de consultas PID limitadas por sandbox.

Se verificaron los 275 artefactos del recibo del 9 de diciembre y el último delta
v54 por reconstrucción SHA-256 completa/CRC; los discos ya coinciden. No se
restauraron ni duplicaron. No se detectó un 86Box/QEMU activo al iniciar.
Terminó la auditoría de exportaciones Interlocked y opcodes de los módulos
exactos de la instalación privada; no instala una optimización ni ejecuta una VM.

DDRAW deja de ser objetivo principal y conserva todas sus obligaciones pendientes,
certificados y campañas fallidas. No hacer pruebas de Street Chaves en esta sesión.
Las prioridades DDRAW que aparecen a continuación son el historial anterior,
no la cola activa de esta sesión.

Se leyó la nueva petición adjunta y el AGENTS.md vigente. El recibo R53 de 412
artefactos y el último delta de discos se verificaron por hashes, CRC y
reconstrucción completa; los discos de trabajo ya coinciden con el checkpoint,
por lo que no se restauraron ni copiaron de nuevo. No se repitieron las pruebas
aritméticas, funcionales o temporales aceptadas.

Los artefactos nuevos se guardan en `performance-v54`. El contrato sigue siendo
Performance-R53, sin modificar Strict ni la ISO v25. Terminaron cuatro cohortes:
`native-contract-profile386-r1`, `native-caller-binding386-r1` y
`api-one-site386-r1` y `api-second-site386-r1`. Sus deltas compactos tienen
reconstrucción SHA-256 completa y CRC verificados. DDRAW.DLL sigue canónico.
Ambos ensayos individuales terminaron con 384 muestras correctas por sitio y
fallaron la precisión A/A. No queda una VM propia activa: PID propios ausentes,
locks liberados. Último checkpoint: `api-second-site386-r1-compact-checkpoint.json`.
Terminó la verificación final de referencias heredadas, del recibo R53 y de la ISO v25.
No hay una variante de sistema admitida ni integrada.

El perfil nativo verificó píxeles y padding en 24 Blt; ocho operaciones con clave
de destino devolvieron DDERR_NOCOLORKEYHW. La conversión 32→24 devolvió E_NOTIMPL.
La presentación no quedó verificada: 0/221 píxeles coincidentes, pese a BitBlt TRUE.
Los 16 contadores registraron 36 instrucciones retiradas. Se seleccionaron sólo
tres ventanas adicionales: 1B1B4 (8), 1B1C9 (8), 1B2A5 (2); sin ahorro certificado.

Ocho observaciones enlazaron los sitios prioritarios con buffers, cabeceras y
llamadores reales de Blt, manteniendo una referencia propia a la superficie.
La copia HEL identificada copia una tabla de callbacks de datos, no instrucciones.
Siguen abiertos los escritores completos de callbacks y consumidores necesarios.
La revisión acotada nueva cerró el sufijo de ambos sitios y su único ayudante:
193 instrucciones sin llamadas ni saltos indirectos. No demuestra ausencia global
de alias de código ni cierra consumidores ajenos a ese sufijo.
Las aplicaciones sólo accedieron a píxeles dentro de Lock/Unlock; no se alteraron
protecciones de buffers del proveedor ni se extendió el préstamo tras Unlock.

El ensayo COW individual de 1B14A produjo 384 muestras de la API pública, con 1B17C
original y todos los píxeles/padding correctos. NO pasó el criterio predeclarado:
N=1024, mediana A−B 19,8557 ciclos, bootstrap95 [14,1592;132,7693], A/A absoluto
p95 3639,2152 ciclos. El ruido supera el efecto y no hay ahorro API confirmado.
Se conservan los extremos y no se repetirá para buscar una confirmación positiva.
No equivale a admisión ni integración de sistema. El ahorro combinado histórico
de 35,6876/36,2651 ciclos del componente interno permanece separado e intacto.

La exclusión compartida `performance-v53/active-vm.lock` se adquiere antes de
preparar discos; no lanzar otro NT4 ni editar el juego de trabajo mientras exista.
La medición de frecuencia es diagnóstica, no temporal. Puede seleccionar como
máximo tres candidatos adicionales, sin atribuir los 36 ciclos a cada sitio.
Ver `performance-v54/resume-verification.json` y `native-profile-r2-predeclared.json`.

Prioridad de admisión: 0x1B14A y 0x1B17C, individualmente. Siguen por cerrar la
composición con el proveedor y los consumidores necesarios de código dentro de
un dominio explícito. Una relación local o un censo de punteros no equivale a
esa admisión. La integración y estabilidad de una imagen optimizada son etapas condicionales.
Street Chaves en NT4 no es objetivo; se conserva la evidencia de IDirectDraw4.

El segundo sitio produjo mediana A−B 16.0826 ciclos en
N=1024, A/A p95 368.1235; no hay ahorro API confirmado para ninguno.
Informe nuevo: `performance-v54/INFORME-CONTINUACION-DDRAW-20261209-ES.md`.
La primera admisión/integración sigue pendiente por los consumidores, callbacks
y recuperación nativa que constan en las evaluaciones individuales r2.

## Punto de reanudación verificado

- Perfil **Performance-R53 separado autorizado** en `performance-v53/contract-adoption.json`.
  La autorización del perfil no admite automáticamente ningún parche.
- Checkpoint `DDRAW-function-debug386-r1`: delta de 779473 bytes,
  SHA-256 `afe3418b9c1dd59181d2a532b9f3947b583502f74b62371bb09b83c9fd3fcdf3`;
  recibo con reconstrucción completa y CRC verificados. Se comprobará de nuevo
  antes de cualquier restauración.
- `DDRAW-function-debug386-r1-analysis.json`: nueve llamadas, nueve breakpoints,
  dieciocho pasos y cuatro fallos recuperados; píxeles, padding y contextos
  excepcionales equivalentes sobre memoria VirtualAlloc propia. Alcance: función
  interna; no certifica recuperación sobre buffers de superficies del proveedor.
- `DDRAW-external-debug-analysis.json`: tres pares de API con píxeles iguales,
  seis breakpoints y doce pasos sobre superficies reales. La protección del buffer
  del proveedor falló con error 87; se conserva ese resultado negativo.

## Trabajo encontrado en curso

La cohorte `DDRAW-function-timing386-r1` terminó sin errores. Su delta cerrado
de 806988 bytes quedó reconstruido y verificado antes de reutilizar el único juego
de discos `performance-v53/DDRAW-debug386-r1/vm` para
`DDRAW-function-timing386-r2`, ya terminada sin errores. Consultar el lock y su
proceso antes de iniciar cualquier VM o editar esos discos.

Esta cohorte prueba el paso a paso en RVA 1B14A y mide la **variante combinada**
1B14A + 1B17C; sus tiempos no demostrarían por sí solos el beneficio de 1B17C aislado.
La prueba aritmética adicional está en `DDRAW-extra-1B14A-proof.json`.

La primera cohorte cerró nueve breakpoints, 27 pasos y cuatro recuperaciones con
contextos exactos, píxeles y padding iguales. Se conservaron las 576 muestras.
En el caso primario, la mediana A−B fue 35.5372 ciclos/modelo/llamada, límite inferior
bootstrap95 de 20.1503 y A/A absoluto p95 de 7.5461. Sólo 7/8 grupos (87.5 %) fueron
positivos; por ello **no pasó el criterio predeclarado de al menos 90 %**, aunque
los otros tres criterios sí pasaron. El segundo arranque no borra ese resultado.

El analizador temporal heredado confundía el campo de fase de un evento kind-20
con su dirección de código. Se corrigió para leer el campo 6; no se repitió el
experimento ni se modificaron sus journals. El análisis temporal se publicó en
`DDRAW-function-timing386-r1-timing-analysis.json`, conservando separado el análisis
funcional previo. El recibo `DDRAW-analysis-parser-correction.json` documenta la
corrección y los eventos originales permiten comprobarla.

La segunda cohorte cerró otras 576 muestras. Su caso primario dio mediana
35.8237 ciclos y 8/8 grupos positivos; el A/A absoluto
p95 fue 130.7559 ciclos, por encima de la mitad del ahorro. También falló su
criterio de precisión. `DDRAW-two-boot-timing-decision.json` conserva ambas cohortes
y 1152 muestras: **la campaña piloto no confirmó ahorro bajo su protocolo**.

El otro chat dejó preparado `DDRAW-concurrency-lab-r1`. Ya se ejecutó como
`DDRAW-concurrency386-r1`: pasaron 432 Blt de API pública, tres variantes, dos hilos,
seis superficies independientes por variante, todos sus píxeles y padding,
retenciones de referencia y joins anteriores a Release. No se probaron todos los
interleavings ni el acceso simultáneo de dos propietarios a una misma superficie.
Su checkpoint de 839644 bytes quedó reconstruido y verificado.

## Campaña de precisión actual

Las cohortes **`DDRAW-function-precision386-r1`** y
**`DDRAW-function-precision386-r2`** terminaron sobre el mismo único juego de
discos privado, guardando su delta antes de cada reutilización. Protocolo independiente:
`DDRAW-function-precision-predeclared.json`. El piloto fallido se conserva íntegro.
Se aumentaron bloques a 4096 y 16384 llamadas y grupos a ocho por orden, con el
caso primario fijado en 16384 antes de mirar sus resultados. Se eleva solamente
la prioridad del proceso/hilo invitado a HIGH/HIGHEST, restaurándola al terminar;
la prioridad del host no cambia. Los cuatro umbrales de aceptación se conservan.
Se requieren dos arranques independientes, 384 muestras cada uno, sin excluir
outliers. Se reutilizan las pruebas funcionales, TF y recuperación ya aprobadas;
no se repiten sólo por este cambio de método temporal.

El primer arranque de precisión cerró sus 384 muestras y pasó el caso principal
de 16384 llamadas: mediana 35.6876 ciclos, 15/16 grupos positivos y A/A absoluto
p95 de 14.0804 ciclos. El caso secundario de 4096 no pasó su control A/A y también
se conserva. El segundo cerró otras 384 muestras: mediana principal 36.2651
ciclos, 16/16 grupos positivos y A/A absoluto p95 de 9.6925. Ambos arranques
pasaron los cuatro criterios del caso principal. La mejora queda confirmada
únicamente para el dominio de componente y prioridad descrito por el protocolo.

Último checkpoint de discos:
`DDRAW-function-precision386-r2-compact-checkpoint.json` (delta de 865126 bytes).
Los resultados completos de cada cohorte se analizaron y guardaron antes de volver
a reutilizar esos discos. No queda una VM propia activa.

Mientras se esperaba se auditó sólo la misma función, sin ampliar una imagen:
32 multiplicaciones por tres, 16 ventanas con equivalencia aritmética local y
16 diferidas. Se reutilizó el certificado anterior cuando los bytes coincidían
y se resolvieron únicamente consultas nuevas. Las catorce ventanas adicionales
a las dos probadas siguen sin cobertura dinámica, admisión o instalación.

## Cola de cierre y condición de integración

1. Conservar las dos campañas temporales y todos sus outliers; la precisión bajo
   prioridad alta no cambia el resultado fallido del piloto.
2. Conservar los certificados de depuración y aritmética local y mantener separado
   el resultado del componente de un futuro resultado temporal de API completa.
3. Cerrar propiedad/vida útil, sincronización/concurrencia y consumidores necesarios
   en un dominio de admisión explícito. Un UNKNOWN dentro del dominio bloquea admisión.
4. Emitir decisión de admisión por variante, con sus evidencias y obligaciones abiertas.
5. Sólo si queda admitida una variante: integrar una optimización en la copia privada,
   verificar diferencias PE/bytes cargados, A/B de API y estabilidad, apagado/reinicio
   nativos y persistencia. No crear ISO ni tocar discos maestros.

**Estado: no hay parche DDRAW admitido o integrado; no se afirma mejora de NT4.**

## Cierre verificado de la continuación del 2026-12-08

Ambos arranques de precisión terminaron y se analizaron. El ahorro quedó confirmado para el dominio de componente predeclarado.
La concurrencia de API pasó 432 Blt. Quedaron 16 ventanas con prueba aritmética
local (dos con validación dinámica) y 16 diferidas. El piloto fallido se conserva.
No hay nueva admisión o instalación de sistema, ni una ISO promovida.

Último checkpoint: `DDRAW-function-precision386-r2-compact-checkpoint.json`.
Estado de ejecución: no queda una VM propia activa; consultar siempre el lock y
su proceso antes de reanudar. Informe: `performance-v53/INFORME-CONTINUACION-DDRAW-20261208-ES.md`.
Recibo: `performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json`. Próximo trabajo: contratos de consumidores
y llamadores para los dos sitios; luego las catorce ventanas estáticas pendientes,
sin saltar sus obligaciones de datos, flags, depuración y recuperación.

## Checkpoint v55 después de la segunda cohorte

R2 terminó normalmente: 365 filas, ocho historias con todos los retornos linealizables, 32 comprobaciones individuales de hilos y 192 controles A/A. La precisión falló en N64/1024/4096: p95 absoluto 8.5774/41.4137/14.8887 ciclos frente al umbral predeclarado de1. CAS completo mediano1046.1743 ciclos en N4096, sin ahorro de candidato confirmado. No repetir esta cohorte para buscar aprobación; cambiar de componente/instrumental si hace falta medir efectos pequeños. Delta r2 de875928 bytes reconstruido y verificado; cuatro módulos NTOSKRNL/KERNEL32/NTDLL/HAL sin cambios. No queda una VM propia activa. Último checkpoint válido de discos: performance-v55/system-route-profile386-r2-compact-checkpoint.json. Continúa sesión hasta07:23:20UTC.


## Componentes activos: beneficio acotado y negativos de depuración

ROM privada sin discos completó1152 muestras PIT con controles A/A-B/B y reloj contrastado. Cache positivo del detector: ahorro60.0007 ciclos enN4096; cache frío penaliza33.9985. AddLarge sin recarga redundante: ahorro3.9981 ciclos y3 bytes. Ambos tienen relación normal demostrada, pero watchpoints386 cambian los eventos #DB: cache0/1 y argumentoAddLarge2/1 original/candidato. Sustituciones incondicionales rechazadas; no hay integración. Se prepara observador que mide estado real del cache y caminos de Compare64 antes de atribuir beneficios acumulados o proponer disposición de ramas. Informe intermedio: performance-v55/HALLAZGOS-INTERLOCKED-ACTIVOS-ES.md. Un nuevo86Box ajeno PID26032 impidió el control ROM del observador revisado; no se inició ni detuvo otra VM. Continúa trabajo offline autorizado.


## Predicados y selección real cerrados

La cohorte branch-route-profile386-r1 terminó y guardó delta872079 bytes verificado. Cache: arranque/sin etiqueta12382 fríos y14315 positivos (53.62%); fase9:267 positivos; fase10:3 positivos. Cero rechazados/otros/no-legibles. Compare64 tuvo65448 entradas, comparaciones bajas/altas, stores de éxito y retornos; cero mismatch/fallos observados. No construir disposición de fallos frecuentes. Cinco Interlocked escalares saltan en RAM directamente al cuerpo compatible por adaptación v25; prefijos de guardar/restaurar/selección del disco están fuera del camino normal y se descartan como objetivo. PrepareWrite200703 entradas,200702 salidas calientes, una activación v25, cero llamadas directas MM y dos lecturas fault-in. El propio activador restauró el epílogo residente. NTDLL:54724 LOCK INC,52966 LOCK DEC finales,1815 recursivos,84 intentos CMPXCHG TryEnter; rama spin CMPXCHG no observada. No extrapolar ausencia global.

La entrada QSI real apunta a otro fast-CAS existente enFA080, idéntico al prototipo conservado y RAM. El contador previo F9D40 mide sólo fallback completo (1), no todos los CAS. Ambos productores de cache mantienen los guardas; ninguna ruta nueva fue instalada por v55. Se preparan sondas de fast/commit/retorno/fallback para resolver su frecuencia antes de optimizarla. Último delta: performance-v55/branch-route-profile386-r1-compact-checkpoint.json. No hay VM propia activa en este checkpoint.


## Checkpoint de memoria y cohorte censurada

La cohorte de600000ms quedó censurada por el watchdog heredado240000ms del NT4PERF.DLL original del banco; hash del padre confirmado. Se preservaron RAM/agregados/traza, resultado negativo sin journal completo y delta872727 bytes reconstruido/CRC. No fue un bugcheck ni una atribución de fallo a Interlocked. R2 conserva ese watchdog y reduce inactividad a120000ms, añade journal parcial inicial y espejos del intervalo. Existe un único coordinador wait_for_selected_routes_r2_v55.py (sesión72481); espera al emulador ajeno sin lock ni preparación y arrancará una vez, hasta06:58:20UTC como máximo. Consultar selected-route-steady386-r2-resource-wait.json. No iniciar otro emulador ni duplicar el coordinador mientras esté WAITING/STARTING/RUNNING.

MmSizeOfMdl normal cubre ahora todo ULONG: prueba positiva previa reutilizada y dominios cero/alto añadidos. Longitud cero devuelve0x40001c/0x400020 según alineación; sólo SizeWORD reduce eso a28/32. IoAllocateMdl impone16376 páginas máximo ylookaside fijo23 páginas/120bytes; el origen y los límites NT4 son propios. IoFreeMdl no llama directamente aMmUnlockPages; se encontró un bloque de limpieza parcial deMmProbeAndLockPages, sin cerrar todo SEH. Conteos679alloc/free y416lock/unlock no prueban generaciones por objeto.

MmCreateMdl preasignado tiene relación normal compuesta con todos los GPR,FLAGS ymemoria, más384 estados Unicorn. Quedaron intactos8bytes de cabecera que no inicializa. Se conservó el modelo inicial dePC relativo como NO cualificado para pila física; revisión r2 usaVA0x8011fd92 delCALL y la confirmó el oráculo. CPU/fallos/depuración/capacidadPFN/vida útil siguen separados. Sin parche nuevo admitido ointegrado.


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

## v55: cierre de rangos completos y rechazo de LEA

La revisión native-complete-CFG-extents-r3.json deriva los límites desde instrucciones completas: Pop17, Push15, Compare64 50, AddLarge49, Inc/Dec10 bytes. Corrige el rango previo de Push14, que omitía el último cero de RET imm16. Fuente/disco/RAM y ROM privada completos coinciden. Los contratos normales ya decodificaban RET completo; no se repitieron pruebas aceptadas.

Se rechazó SUB ESP,8→LEA ESP,[ESP-8] por contraejemplos de flags y memoria residual pese a igualdad de GPR. Ledger de162PCs por fase/CPL: Pop32626, Push29823, Compare64 65356, AddLarge5892; Exfi386Inc/Dec0 observados. admission-ledger.json distingue ocho familias normales, seis decisiones focalizadas y cero nuevas admisiones. Cápsula metodológica final disponible con recibo, sin transferir binarios ni layouts.

## v55: cierre offline de obligaciones activas

La ROM adicional no inició antes de07:05:08UTC porque86Box ajeno seguía activo; el waiter75565 terminó y no quedan trabajos propios. native-fault-ROM-not-executed.json conserva ese resultado no ejecutado. PrepareWrite-PFN-liveness.json recorre33estados: tres comparaciones, decisiones unsigned equivalentes y EAX sobrescrito antes de llamadas externas; flags de rechazo aún llegan a excepción. El catálogo arquitectónico liga57sitios de acceso/privilegio de seis funciones, distingue SS/DS y no afirma recuperación deCPU ejecutada. Informe actualizado, referencias locales verificadas; próxima obligación: sellado de integridad y recibo al completar el plazo original.

## Cierre definitivo v55 por plazo de cinco horas

2026-12-10T07:23:34.893925+00:00 UTC. La ROM adicional de fallos no se ejecutó: estado NOT_STARTED_RESOURCE_WINDOW_CLOSED. El recurso permaneció ocupado hasta cerrar su ventana. No se detuvo ningún emulador ajeno; la prueba queda pendiente y no aporta una garantía de recuperación.

Sin VM NT4 propia ni coordinador activo. Último delta válido selected-route-steady386-r2,873128bytes; no restaurar con preparador v54. Ocho familias normales, siete decisiones focalizadas,1504estados de oráculo, cero admisiones o integración nuevas. Reporte: performance-v55/INFORME-INTERLOCKED-SISTEMA-386-20261210-ES.md. Reanudar sólo con nueva autorización; pendientes concretos en NEXT-ACTIONS.md y ledger r2.
