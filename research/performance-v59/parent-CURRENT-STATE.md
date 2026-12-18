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

## Nueva sesión v56 autorizada

Inicio11:40:35UTC, plazo16:40:35UTC; cierre de experimentos16:20:35UTC. Se retoma v55 sin modificar sus ejecutores ni sus resultados. Verificación de recibos/delta pendiente antes de usar WORK. Instrucciones globales y Descargas leídas.

## v56: primer checkpoint científico

Padre verificado:1006hashes,656blobsCAS,delta completo yCRC; WORK coincide. Un único waiter64786/PID21992 espera emulador ajenoPID24008, sin mutarlo. Cinco leyes/negativos FLAGS ycuatro ventanas nativas ligadas: IF impide LAHF/SAHF directo. AddLargeStatistic normal cerrado,512oráculos nuevos; no lectura64atómica inferida. Variante de máscaraPFN16 conserva EAX exacto y todas las flags trasCMP; SF/ZF intermedias difieren, registradas. Nuevo banco1152muestras preparado, aún no medido. Cero integración; plazo16:40:35UTC.

## v56: controles preparados, integración no admitida

1536estados Unicorn nuevos cualifican bytes del bancoPFN/FLAGS. PFN AND16+CMP conserva estado normal completo; LAHF/SAHF sólo cinco flags, con diferencias OF y memoria residual preservadas; PUSHF16 también cambia residuo. MediciónPIT aún no ejecutada. Variantes originales conservan decisiones y contraejemplos; conjuntoILPelegible vacío, sin coeficientes inventados. No hay parche admitido. Waiter64786 sigue siendo el único coordinador.

## v56: contratos NTDLL y orden de publicación

RtlLeave fast/recursivo cerrado mediante36celdas e inyectividad;512oráculos. Ambas ramas reducenLockCount, flags finales deLOCKDEC conCF0. Primera formulación de arrays inconclusa preservada sin repetirla. RtlEnter libre/recursivo conSpinCount0 yFS=TEB cerrado por52celdas;512oráculos, AFfinal indefinida excluida. Primer oráculo falló porSS de16bits implícito trasGDTR: diagnóstico registraRET leyendo0x800; r2 configuraCS/SS/DS/ES planos32bits yFS TEB, pasó. BinariosNTDLLsin cambios. Modelo dehandoff20órdenes correctos;2contraejemplos reordenandoOwnerstore y16al perderatomicidadRMW. No prueba universal ni composición deWait/Wake/vidaútil/fallos/debug.3072casos deentrada independientes nuevos v56 en total. Waiter64786/PID21992 sigueúnico, sin iniciar aún.

## v56: control CPU de fallos cerrado y nueva cola única

ROM ejecutada13:05UTC:10casos completos enAm386DX40. Primer análisis tuvo4diferencias sólo enDWORDalto no inicializado entrecasos; oráculo r2propaga estadoesperado entrecasos sin sembrarlo desde resultadosmedidos, añadecomparaciónprefallo y mantiene8bytes:10sin discrepancias. Sin repetirCPU. RMWreportaerror0clasedelectura: observación delmodelo, no certificaciónfísica.

Cinco trabajadores kernel despuésdePrepareWrite cerrados con52bytes de regiones, flags deentrada separadasdelasvivas y todosGPR/memoriaresidual;1280oráculos. CASkernelfallo lee2veces ynoescribe target; documentado separado deCASprivado. MáscaraPFN16 tiene contraejemploNMI deSF/ZF guardadas enpila pese a convergencia trasCMP; no admitida. LAHF/SETO/ADD/SAHF conserva6aritméticas siAXdisponible, pero cambiaresiduopila;512oráculos. BancoPITpreferido r2de1536muestras/4hipótesis aúnpendiente. No correrelr1nuncaejecutado.

PerfilOSpreferido sync-desktop-lab-r2/V56S2.BIN,16CSprivados,4hilos,ventana/timer y80capturasInterlocked. Capturadorcompilado cualificado5casos conregistrosalterados; primerfixturefallóunmappedfetch, diagnósticoconhooks pasó y r2usaUc fresco porcaso; causaespecífica deUnicornno afirmada. Veranálisisr2. Un únicocoordinadorCPU followups86403 esperaPID13168paraPITy luegoOS. Estadoen cpu-followups-resource-wait.json; no duplicarlo. RunnerOS run_guest_r2_v56.py verificaWORKcontraultimodelta antesdepreparar; usaobservadorycalificacionesv55sinrepetirlas. Cero integración. Plazov5616:40:35UTC, cerrarensayos16:20:35.


## v56: PrepareWrite rápido residente, cuatro ramas normales
Contrato r5: quince leyes de inyectividad por pares reutilizadas por hash/AST, cuatro caminos usuario/kernel × PFN bajo/alto. Ocho GPR, FLAGS definidas, retorno y248bytes declarados completos; búfer temporal128bytes, no MDL. Oráculo nuevo256casos: pila4KB, contexto4KB y metadatos PDE/PTE, DF inicial0/1. Total lógico nuevo5120entradas; cinco capturas artificiales adicionales separadas. Dominio: una página, ancho1..4, presente/escribible, permisos válidos, regiones disjuntas, IF0; no se certifican paging/fallos/COW/SEH/NMI/DMA/MP/vida útil/depuración. UNKNOWN y errores de instrumental conservados en PrepareWrite/attempt-history.json. Sin candidato admitido. Coordinador86403 sigue siendo único; consultar su estado antes de lanzar.


## v56: composición de las cinco funciones escalares completas
Desde cada exportación seleccionada residente se prueba el prefijo, se descarga la precondición del PrepareWrite rápido ya demostrado, y se prueba el trabajador hastaRET. Cobertura de las cuatro ramas del lema comprobada. Marcos/destino/metadata disjuntos, destino alineado4, páginas presentes escribibles y rangoESP conservador80010100h..FFFE0000h. Fuera de ese dominio no se reclama equivalencia. Oráculo nuevo1280casos ejecuta los bytes residentes reales, con pila4KB completa y ambas ramas de permisos. Exchange conserva su lectura previa aCLI y tiene2lecturas del destino; CAS fallido2lecturas/0escrituras. Total lógico nuevo6400entradas, más5fixtures de captura y1par adversarial separados. AddLargeStatistic:6historias de instrucciones serializadas conservan la suma completa bajoCF por contexto; lector partido negativo y56/70intercalados de mitadesRMW MP negativos. No sustituyen los210/252negativos anteriores. AddLarge candidato existente: editar el argumento tras su primera lectura produce memoriaA/B=0/1 frente1/77, con retornoGPR/FLAGS igual; prueba de intervención abstracta, no entrega#DB nativa. Sin admisión nueva ni integración. PRINCIPIOS-ARQUITECTONICOS-ES.md documenta traslado exclusivo de métodos.


## v56: alias de Compare64 y trabajador real de NTDLL TryEnter
Compare64 añade cuatro particiones de punteros iguales a las ocho familias previas: target=desired, target=comparand, desired=comparand, todosiguales. Se conserva alineación8 y se prueba memoria física única;512casos nuevos verifican pila y snapshots antes deCLI, con escrituras bajoIF0. TryEnter originalNTDLL7708..7754 coincide en disco/original/RAM de7procesos presentes;7ventanas del asistente kernel coinciden disco/RAM. Ruta condicional deCS1B:40B03→F5670→F2B40→F2800→DBE40→EA31D→EA981→EAAA1→3F844, sólo tras guardas pertinentes. Las84tentativas v55 en7716 no se convierten en frecuencia medida de commitsEAAA1: esos sitios no estaban sondeados. El primer trabajador formal/oráculo256 usaba ESP separado deEBP y excluía el marco real; resultados válidos sólo para ese fragmento, conservados. Auditoría del prólogo40AAF/40AE5/40AF5 y revisiónr2: ESP=EBP, IF0/DF0, scratchEBP-4 y framehasta+78;2caminos normales y256casos nuevos con página unificada. Se conservan todos los bits noaritméticos deFLAGS guardadas, incluidoRF/TF como imagen; EIP+5, EAXantiguo. Fallo:2lecturas/0escrituras de destino. No se prueba aún retorno común/IRET ni COW/fallos/depuración/vidaútil. Total7424entradas lógicas nuevas, ámbitos separados, más5fixtures y1par adversarial. Errata de metadatos: campo antiguo accepted_tests_not_replayed era demasiado amplio;15consultas formales se repitieron accidentalmenteuna vez, sin replayCPU/PIT/OS. Ninguna admisión o integración; el coordinador86403 mantiene su cola original y espera al86Boxajeno.


## v56: PIT completo, perfil Windows mixto y siguiente banco independiente
PIT1536muestras completo, fuente/modelo/reloj/checksums y criterios intactos. Ahorro aN4096: AND16−2.001116ciclos/+1byte; LAHF5+2.999628ciclos/0bytes; PUSHF16−4.002232ciclos/−2bytes; LAHF6−2.999628ciclos/−5bytes. SóloLAHF5 pasa beneficio de componente; AH/OF/IF/pila/depuración impiden admisión automática en las ventanas activas. Archivos FLAGS-PIT-r2/compact-summary.json yRESULTADOS-ES.md. Coordinador86403 terminó ambos trabajos14:10:01UTC. Perfil sync-desktop386-r2:16contenciones,4hilos×64 y80capturasAPI pasan, FLAGSsin diferencias; timer15, Paints0, Jerrors1. Resultado funcional globalFALSO yfinal43B0BAD0; no se aprueba escritorio/estabilidad. Eventos:39CreateEvent,39publicacionesCAS,26Wait/26Wake/26SetEvent, cero cierres perdedores/fallosobservados en esta cohorte. Delta cerrado y reconstruidoCRC/SHA; post-sync-profile-integrity verifica4módulos intactos,2referencias protegidas y400referenciasSMT. Retorno común nativo sinAPC/debug hastaIRETD: registros/selectores/memoria explícita demostrados;256casos nuevos,128incluyen trabajadorTry real. Descriptores válidos yaaccedidos asumidos, memoriaGDTcomprobada enfixture; transiciónIRET noejecutada. Total lógico7680entradas, ámbitosseparados. Nuevo Try-assist386-r1 preparado:32CSpropias/96llamadas,185sondas, sin repetir banco previo ni escritorio. Planr1 no se ejecutó por prerrequisito global no cumplido; planr2 independiente preserva negativo y exige integridad/subgrupos aprobados. Único coordinador nuevo sesión20029, run_try_followup_v56.py; espera86Box14480ajeno, no lo altera. EstadoTry-assist386-r1-resource-wait.json. Ningún candidato nuevo admitido, ningunaISO promovida.


## v56: política de guardas y propuesta LEA del contexto
PrepareWrite adaptado:29caminos de clasificación, cobertura y no escrituras demostrados;680casos nuevos con PDE/PTE/permiso/PFN/probe-límite. Resultados:12validados,488rechazos,144necesitanresolverausencia,36necesitanresolverlectura. No se simulan nise certifican traduccioneshardware o éxitoMM/COW. Nueva ventana realmente ubicada trasREP STOSD32, RVA F2C6B: LEA EDI,[EBP-90h]6B frenteLEA EDI,[EDI-80h]3B, bajoEDI=EBP-10h. Igualdad de8GPR/FLAGS/memoria/retorno normal y enlace REPmod32 demostrados,512casos. Contraejemplo por ediciónEDI conservado; noadmisión. PITnuevo384muestras preparado, wrappers64casos; no se haejecutado, no cuantificar ciclos. No confundir conSUBESP→LEA rechazado. Diagnóstico de pintura independiente r2 preparado, dosventanas con señales WM_PAINT/BeginPaint/clip/UpdateWindow/GetDC/píxel; noVM ni coordinadoradicional. Primercompilador rechazó_memset porZeroMemory, conservado; r2usaWNDCLASSestático BSS, sinCRTniimports noverificados. Total lógico8936entradas nuevas en ámbitos separados, más5fixtures y1paradversarial. CoordinadorTry20029espera86Box14480ajeno. Prioridad siguiente: trabajadorfastCAS privado realmenteactivo953commitsv55 yestadoFLAGS/retorno del servicio.


## v56: servicio rápido privado, rechazo PFN y TryEnter medido
Servicio privadoFA080 de346B ypuenteK32 ligados disco/RAM en2cohortes. Cuatro caminos normales completos aRET16,512casos; FLAGSdeentrada delkernel restauradas, FLAGSusuario sóloCFborrado, comparación temporal separada. SufijoK32fast5C13F..RET12: matemático completo y512casos;133salidas devuelvenCF1público aunque se entróconCF0atendido, porCMPComparand−old. Las80capturasWindows previas también conservanbitsnoaritméticosPUSHFD=202h. Nueva variante sólofragmento340B eliminaAND EDX,FFFFF000h enFA17E;6bytespotenciales, saltos mapeados, anclaCALLanterior estable. Cuatro caminos válidos y512casos pasan. Nuevo dominio PFNrechazado: una ruta compartida porVGA/>=32MiB llegaF9F60 conregistros/FLAGS/pila/marco/destino conservados enambasversiones;256paresbyte. No se ejecutó ni simuló éxito delrespaldo nativo. ComponentePITPFN calificado256casos y6consultas; planpreferido native-math-PIT-r2 suma768muestrasnuevas conLEA, sin repetir1152/1536aceptadas ni384noejecutadas. Todo siguefuera deadmisión; ciclos nuevos aúnpendientes. Try terminó14:59:05UTC,32CS/96llamadasexplícitas correctas. Fase24:128tentativasCMP/guardas/trabajadores/avancesEIP/transferenciasretorno,64éxitos/64fallos, retornosfree64/other32/recursive32. Sonconteosdefaseconllamadasinternas/fondo, noemparejamiento96a128. DeltaTry cerradoyverificado. Únicocoordinadoractual sesión66126 run_final_followups_v56.py: PIT768→perfilventanasCAS1024llamadas→diagnósticopinturaR3. Espera86Box14060ajeno. No se ejecutaron planesgráficosr1/r2; r3inicializaRECTantesdeAPIs ycalificóimportssinCRT. Total lógico10984entradas nuevas porámbito, más5fixtures y1paradversarial. Ningúncandidatoadmitido/integrado; máscaras/permisos de validación no debilitados por una clasificación equivalente.


## v56: trazas explícitas y límite arquitectónico de la máscaraPFN
Cuatro pares normales y un rechazo conservan orden, anchura, dirección lineal y valor de accesos de datos explícitos bajo mapeoPC. Prefijo público/desconocido conserva estado y cuatro eventos hasta588C2;128pares nuevos, cuerpo nativo no simulado. Total11112entradas lógicas porámbito,5fixtures y2pares adversariales separados. NMIabstracta dejaFLAGSresiduales87h frente83h en pila aunque retornoGPR/FLAGS/destino coincida; no entregaNMIhardware certificada ni admisión. MEMORY-MODEL-SCOPE-ES distingue byteslineales de alias físicos/pagewalk/COW/MMIO. Coordinador66126 sigueúnico esperando86Box14060; otros dos terminados. NEXT-ACTIONS ycola corregidos; instrucciones globales/Descargas/proyecto releídas sin cambios de contrato.


## v56: segunda medición PIT, auxiliarLEA completo y XADD real
PITnuevo768completo: LEAcompactaN4096ahorro0, puerta falsa; máscaraPFNprivadaahorro2.005208ciclos agregado, IC95[2.001116,3.001674], controlp95.004092, puerta componente verdadera. DesgloseexploratorioaltoPFNválidoronda4, otrosrondan2; no mezclaWindowsmedida ni rendimiento integrado. TotalPITnuevo2304,1152padreconservados. LEA auxiliar529→526Bcuatrocaminos completos normalesy256oráculos nuevos; cero beneficio temporal. Tres trabajadoresK32XADD activoscondicionalesEB739/EB880/EBC63 ligadosdisco/RAM2cohortes, relaciónnormalmarco realESP=EBPy768oráculos nuevos,1lectura/1escritura. Guardas/IRET/fallos no certificados. MDLcompone solicitudpositiva/capacidadencabezadohasta16376páginas; no propiedadreal; negativo120Bfuera23páginasconservado. Ledger12136entradasofflineporámbito,5fixturesy2paresadversariales. Ceroelegibles/admisiones/integración/bytesrecuperados. Coordinador66126ahoraejecutaCAS-window386-r1trascerrarPIT; no inspeccionardiscosmutablemientraslock.


## v56: frecuencia directa CAS ya medida
CAS-window386-r1 completado15:47:55UTC:1024llamadas privadas,512match/512mismatch, todascomprobacionespasan. Cadafase27/28: máscaraPFN512/resta512/CMPhigh512/commit512/retorno512,fallos0/bytemismatch0; CMPlow0 yLEA0. Fase0:LEA201365 yPFN855. Intervaloalto válido concuerda con loscaminos observados, sinPTEporhit ni extrapolación de ahorro completo. Delta789537bytes cerradoCRC/SHA, últimoWORKválidoahoraCAS-window386-r1. Coordinador66126esperapinturaR3sobre86Box7448ajeno, noalterado. Reporte enpreparación, plazo16:40:35UTC/cierredesde16:20:35.


## v56: corrección del alcance NMI y cierre del último coordinador
66126terminó16:00:36UTC: PIT768yCAS1024completos; paintR3NOT_STARTED_RESOURCE_WINDOW_CLOSED por86Box7448ajeno. Sinplazoampliado,nuevocoordinadorniVMpropia. ÚltimoWORKdeltaCAS789537Bverificado. AuditoríaNMI nueva2capturas: IDTvector2tipo5taskgate58→TSS8014B308→EIP801400EC, originalNT4/disco/RAMiguales; HalHandleNMI80012CF2. CFGHALnormal323BsinRET/terminal2E33,condicionesbugcheck/debugger. NegativosabstractosNMI misma-pila preservadosperoNOinstancianvector2real ni demuestran residuopila/retornoNMIdeNT4. DiferenciasEDX/FLAGSrequierencontinuidadTSS/consumidores; CPUhiddenTRyentrega/cambio/fallosno certificados. Revisar native-NMI/ALCANCE-Y-CORRECCION-ES.md antesdeusarcualquierconclusiónNMIanterior. Ningunaadmisión; quedan16mininvestigaciónofflineantesdelcierre20min.


## v56: revisión de referencias y fronteras excepcionales
Comprobaciónprevia8200referenciasSHA/1748archivos/0problemas,6160referenciasCAShistóricas; no solucionadorteoremas ni replayCPU/PIT/OS. Documentosde alcance/métodosversionadosr2concorrecciónNMI, originalesconhashesdelledgerconservados. #DB8014004C/#UD801406FC/#PF8014208C: tresinterruptgatesCS8 yventanas96Boriginal/disco/RAMiguales2capturas; noentrega/recuperacióncertificada. CeroVM/coordinadorpropiospendientes. Investigaciónofflinehasta16:20:35UTC, luegoselladode20min, plazo16:40:35.


## v56: último checkpoint de investigación antes del cierre
Resultadosactuales:12136entradasoffline porámbito,5fixtures/2paresabstractos separados,2304PITnuevos/1152reutilizados,10controlesCPUfallos,80capturasAPI/96Try/1024CASprivadas. Frecuencia máscara1024,LEA201365fase0/0faseCAS; LEA0ciclos, PFNalto~4componente,sinmedidaintegrada. VectorNMI2taskgate yHALnormalnoRETcorregidos; tresventanasentradaDB/UD/PForiginal/disco/RAMiguales. PinturaR3noejecutadaventanacerrada;perfilglobalPaints0siguefallido. Se preparanrecibo/verificaciónlinaje sinrestaurarWORK alpadre. Plazo16:40:35UTC, reservarcierre16:20:35UTC. Ceroelegibles/admisiones/integración/ISO.


## v56: cierre reservado iniciado
Desde16:20:35UTC no se inicianexperimentoscientíficos. Coordinadorescerrados ysalidasrecogidas;últimoWORKdeltaCAS789537B. Se verificanlinaje/CRC/SHA/módulos/presupuesto yse sellaelrecibofinalalagotarseventana16:40:35UTC.


## v56: cierre verificado antes del sellado final
Linajecompleto:1005artefactospadre inmutables,656CAS,3copiasexactasdecontinuidad,3flujosdeltareconstruidos igualesWORK. MódulosNTOSKRNL/K32/NTDLL/HALysusfuentesiguales,ISOv25/recibov54intactos,806referenciasSMT. Auditoría9127referencias/1778archivos/0problemas. Cota4.174.678.524Bde15GB, libres318.540.410.880Balcierredeintegridad. Ledgerfinal12136inputs/2304PITnuevos,0elegibles/0integración. Pinturaglobalfallo yR3noejecutadopreservados. Verificadorreadonlydelrecibo preparado; finalesperaalplazo16:40:35UTC. NoVM/coordinadorpropiosni trabajosfuturosprogramados.


## v56: cierre definitivo por plazo autorizado
2026-12-10T16:40:47.630857+00:00UTC. Cincohoras autorizadas agotadas;0admisiones/0integración/0ISO. 12136entradasoffline conámbitos,2304PITnuevos,1024CASprivadas pasan;sinmejoraintegrada. PFNcomponentealto~4ciclos,agregado~2.005;LEA0. NMIrealusa taskgate/TSS, negativosde misma-pila sóloabstractos;consumidores/fallos/lifetimependientes. Perfilglobalpintura fallido;diagnósticor3noejecutadoporventana. WORK coincide con deltaCAS789537B;4módulos/ISO protegidos intactos. NoVM/coordinadorpropiosni trabajo futuro. Informe/ledger/recibofinal enperformance-v56; reanudación requiere nuevaautorización yno sobrescribir divergencias.


## v57: nueva sesión de ocho horas autorizada
Inicio17:17:50UTC10dic2026,plazo01:17:50UTC11dic; cierre00:57:50UTC. Recibov56/2842artefactos verifica sin discrepancias antes de actualizarcontinuidad. Padre guardado enperformance-v57/parent-*.md. PrioridadPNT-r3nunca ejecutado; reconstrucciónWORK pendiente antes de preparar. Ningúnemuladoractivo observado inicialmente; una solaWORK/lock,contratos/referencias intactos.


## v57: padre verificado y diagnóstico prioritario preparado
Deltav56reconstruidoCRC/SHA;3WORK iguales,4módulosyrefsprotegidas intactos. IntentoPNT-r1noarrancó por escritorio privadoAccessDenied5;delta depreparación793629B sellado. Únicocoordinadorr2aprobadofuera sandbox(sesión86933/PID28416) espera86Box3248ajeno,sinalterarlo. Mismpayloadr3/criterios,ningúndatoCPUfabricado. Hipótesisoffline: lanzadorNT4PERF usaSTARTF_USESHOWWINDOW/SW_HIDE yprimerShowWindow puedemantenerocultaventana; pendienteconfirmarPNTvisible/mensajes/HDC.


## v57: PNT-r3 distingue ocultación de fallo BeginPaint
R3completo17:42:29UTC;delta795865Bsellado. A:visibleFALSE,0WM_PAINTordinarios,1BeginPaintválidoalforzar. B:visibleTRUE,16WM_PAINT/16BeginPaintválidos. CeroHDCnulos;dibujoretornos1,timers3/4,cleanupcorrecto. Se predeclarócontrolmisma-ventanaantes/después segundaShowWindow tras GetStartupInfo; lanzarúnicocoordinadorsólotrascerrarR3. Fallov56preservado,noparcheOS.


## v57: sufijoPFN con alias físicos de datos
Nuevamemoriaarrayfísica conmapapáginasestablearbitrario(nonecesariamenteinyectivo),sinregionesdedatosdisjuntas.5paresdecaminos completosnormaleshastaRET16/F9F60,20crucesinviables,0UNKNOWN/contraejemplos. 576inputs pareados nuevos enUnicorn conbackingfísicocompartido,nuevefamiliasypáginacompleta/especificaciónindependientePOP/FLAGS/store-order. Codefuenteindependientededatos; no pagewalk/fallos/NMI/debug/lifetimecertificado,nunaadmisión. Únicocoordinadoractual81344/PID18732esperacontrolgráficoSWstartup;PNT-r3yapasaarnésnoelperfilv56anterior.


## v57 pintura causa confirmada 20261210T1806Z
Causa de pintura confirmada: STARTF_USESHOWWINDOW/SW_HIDE del padre mantiene oculta la primera ventana tras el primer ShowWindow. Misma ventana/clase/hilo: antes0WM_PAINT/0BeginPaint nulos/15timers; segundoShowWindow visible,64WM_PAINT/64BeginPaint válidos/16timers,0errores. Sin cambio de kernel/controlador. Fallo global v56 intacto. Próximo: regresión de secuencia original corregida y DIB privada. Último delta WORK paint-startup386-r1,868473B,CRC/reconstrucción SHA completos.


## v57 alias compuesto y banco completo 1818UTC
PFN: nuevo lema sin precondiciones de alineación/rango/FLAGS,5pares probados20inviables, todos25SMT persistidos; compuesto con67instrucciones del prefijo a fronteras nativas/llamada fría. Sólo semántica RAM exitosa, código separado; UNKNOWN monolítico conservado. Banco nuevo de función completa paginada conPCR/FS/tabla recursiva/stack/trap propios:64llamadas de bytes reales pasan enUnicorn. Primera prueba falló por lectura física del PC virtual en el hook, corregido sin cambiar payload; resultado negativo conservado. Plan nativo4filas de calificación y768medicionesABBA/BAAB/AA/BB listo, pendiente86Box tras regresión gráfica. Ningún candidato admitido.


## v57 MDL ownership y AddLarge 1830UTC
AddLarge: consulta monolítica de alias físicosUNKNOWN conservada; lema local demuestra que dos stores del frame no cambian el argumento, composición de bytes cierra relación normal arbitrando alias. Una lectura menos sigue observable; depuración/fallos/consumidores abiertos. NuevoROM4casos conDR0/DR7LE exacto preparado, aún noejecutado. MDL: callbacks residentes doscapturas=ExAllocatePoolWithTag/ExFreePool, tamaño120, cuatro nodos legibles en cada muestra. Handoff original postallocator supera216casos y negativos de cabezaNULL/frescura; pausa de interleaving falló,216no repetidos. Continuación PC-hook demuestra pérdida de enlace con dos anexadores sin serialización; ownership exclusivo del llamador requerido. Sin certificado de asignación/residencia/generaciones ni integración.


## v57 pintura regresión y native PIT/DB 1834UTC
Pintura: regresión original corregida con segundoShowWindow pasa3ciclos×64pinturas/15timers; DIBFill64/SetPixelABCDEF/BitBlt64 ycleanup pasan. Defecto de banco resuelto; v56fallo global intacto. NuevoPFN completo paginado:768muestras, cuatroceldasCASmatch/mismatch N512/2048, ahorro1.98065–2.00521ciclos; todosgatesAB/AA/BB/reloj pasan. Incluye caller de reset/checksum/FLAGS/stack; noWin32API ni Windowsglobal. AddLargeDB4casos386:controlesA1B77ambos; edición de argumento después del primerread da referenciaA0B1 vs candidatoA1B77, ambosretornos iguales, hardwaretrapDR6B0/PCexacto/IRETD. Consumidor de depuración sigue abierto, sin admisión. WORK último delta paint-regression386-r1,882188B,archivoSHA3e16ca31641023050867ba77b6444aca2c88434b3921bbfa92d8b1f5fbbb7876. Coordinadores terminados/sesiones recogidas,LOCKausente.


## v57 zero20 candidato positivo 1851UTC
Nuevo candidatoPrepareWrite zero20:omite12zero-stores que12campos se sobrescriben antes delguard.529→540B,+11B,0bytesPErecuperados.256pareshelper/320paresdesde5entradas escalares pasan, ochoGPR/FLAGS/pila/objetos completos; solapamiento adverso de contexto producecontraejemplo yrestringe dominio.6lemas vinculan separación física del frame real context=helperSP+20 y leyes de sobrescritura. NuevoPITfuncióncompleta paginada384muestras:ahorro62.9881ciclosN512(CI62.9881–63.0208) y63.0045N2048(CI62.9963–63.0045);AA/BB95 .03274/0, gatespasan. Incluye caller/setup/checks; noWindowsglobal. DosRAMnativas finales conservan128Bcontexto/36Bfuente/540Bresidente exactos, hashesregistrados ahora; stopped_snapshotFalse,noatomicidad de captura inferida. Pendientes:otrosllamadores, fallos/debug/NMI, MMexterno, colocación/consumidores de instalación. Ningunaadmisión niISO.


## v57 censo/layout/debug y alternativa 1913UTC
PrepareWrite:126CALLdirectos enkernel,todoscontext=helperSP+20 yprefijosiguales2RAM;106CALLIAT adicionales en6importadorescanónicos(39AFD,30NTFS,8SERRDR,16STREAMS,2TDI,11WIN32K),0sinclasificar. NTFS/WIN32Kcargados conIAToriginal; otros4disponibles,sin frecuencia inferida.480PEcanonicalesSYS/DLL examinados conoverlaydelta verificado,sinWORK;31MZno parseadosPE(NE/WOW yU40BADporclasificar), censoindirectonoexhaustivo. Inplacezero20pisaría11BnombreexportCPUhelper; sinholguraheaders yganchoactivaciónv25dependientedeF2E48. Planprivadocopia540+desplazar.reloc576B sóloestudiado,noPE. DBzero20:controles128Bcontextoiguales,eventos2→1;editarfuenteenprimerwatch da contextosdistintos. NT4debugger real/noopNMI no certificados; consumidorabierto. Siguientealternativa:zero23 omitir9stores, REP21+LEA36+STOSD2,LEAinicialESP+28(4B) yLEAfinalEDI-128(3B), ventana24B mantendríasufijoF2C71 y tamaño529; aúnporconstruir/medir. Sesiónactiva,ningúncoordinador.


## v57 zero23 positivo y contrato condicional 1935UTC
Zero23mismotamaño construido:ventana24BF2C59..F2C71,529→529B;23zeros,9storesmenos; LEAinicialESP+28 yresetEDI-128. Sufijo entero,LLAMADAS/retornos,latehookF2E48 yexportnames sincambios.256pareshelper+320paresdesde5exportaciones pasan; solapamiento adverso negativo conservado. NuevoPIT384muestrasahorra51.00594ciclosN512(CI51.00594–51.02231),50.99776N2048(CI50.99776–51.00594),gatespasan. DosRAMnativas finales128B/36B/529B exactos.3lemas cubrenpáginasdecontextoporescrituraspreviasdelprólogo,ADidempotenteyfetchmismapágina. DescriptorGDTflatrespaldado; segmentosocultosactualesnodecapturados. Contrato síncronocondicional:prefijoigual/ningúnfaultinitbajodominio/continuacióndesdeF2CBDexacta,incluyendoMMexternosin suponeréxito. NuevoDBzero23campo54/source0:controlesiguales;eventos2→1 yediciónprimerwatchproducecontextosdistintos. No se transfierecertificadodezero20. Próximo:observadorROdecontexto/segmentoscaché enllamadasNT4 reales yfrecuenciasporllamador.0admitidos,0bytesPErecuperados,ISOintacta.


## v57 observer/cache preparación 1955UTC
ObservadorROprivado compiladoSHA783f090d0fc063cbc027af6b29bbb698835c7b6e9ddd5ec1320c1f140b36ef2e:captura cachesactualesSS/DS/ES, propiedadesarg/sourceframe,páginas yretornoagrupado,límite2048buckets,sin escriturasguest/flags/ciclos. Calificaciónnueva2ROM(noflatbases6M/2M/4M+límites3FFF/1FFF/2FFF;yROM2filasidénticoaldezero23parasóloobservadornuevo) preparada; referenciaanteriorreusada,no384PITrepetidos. Coordinadorcontext-calibration activo/esperandorecurso segúnstatus; nunca duplicar. BancoNT4context_profile_v57.c+runnernuevo listo:32rondasarchivoFAT,NTFSopcional,16alloc/free; archivoCREATE_NEWpropio,cleanupúnicodepropio. RunnerbloqueaantesdeprepararWORKsi calificaciónnopasa; aúnnoWindowsVMnuevainiciada. Próximaindependiente:bindingNT4CONTEXT204BdesdeNTDLLRtlRaiseException/RtlInitializeContext, ybancodeTFuserparaelnuevoprefijo, sintransferiraKD/CPL0/NMI.


## v57 20:32UTC: observador calificado y TF propio preparado
El observador supera ambas calificaciones: caches noflat reales y ROM twin de32entradas con resultados arquitectónicos y ciclos idénticos a referencia sellada; referencia no repetida. Context profile coordinador único PID28548/sesión51702 espera86Boxajeno8128, sin tocarlo. Banco propioNT4TF compilado r2 (16casos,8normales/8TF), usa204B deCONTEXTderivadosNTDLLNT4, código privadoRX134B; no ejecutado. Fallo compile-only de3arrays conservado antes de corregirvolatile. Sin candidato integrado,0bytesPE recuperados.


## v57 timestamp correction recorded 2026-12-10T20:27:47.824204+00:00
The preceding heading20:32UTC and interruption heading20:27UTC were manually estimated ahead of the authoritative clock. Use JSON time_UTC fields and checkpoint creation time; no experiment timing or measurement changed. Sole context-profile coordinator remains queued; no new coordinator started.


## v57 checkpoint 2026-12-10T20:41:43.425576+00:00
PerfilNT4referencia cerrado ydeltaWORKnuevo verificado context-profile386-r1.201497entradasPrepareWrite:phase0sinámbito200093,FATfase40=640,NTFSfase41=764,memfase42=0observadas.32roundsFAT(C)/32NTFS(E)/16allocfree pasan. CachesactualesSS10,DS23,ES23 todosflatRW; todasentradasIF0,CPL0,relaciónsource=SP+20 y páginas presentes. ÚnicoPCantesUNKNOWN A0128370 esWIN32KCALLPIC[EBX+127C14]→801F2C40, bytescanónicos=RAM yframepropio probado; todosllamadoresobservadosclasificados, indirectosnoobservadosabiertos. NuevoAddLargePOP43B conserva37Bprefijo y todos17accesosde datos; lema normalaliasarbitrario y128paresfuncióncompleta pasan. FLAGSoriginalguardadasdespuésSUBESP8, noFLAGSaritméticasdeentrada; oraclefallidocaso0originalconservadoycorregidoconfórmulamatemática. Preparados8rowscalificación+384PITnuevos aúnnoejecutados. CoordinadorúnicoTF sesión8422PID23884 esperarecursoajeno17780; ningúncandidato cargado.


## v57 checkpoint 2026-12-10T21:00:01.567431+00:00
AddLargePOP43:4lemasvivacidadIRQdemuestranqueescriturasdebajoESP noalcanzanlocales/EBP/retornoaúnvivos, bajocontratodehandlerconvencional. Prefijo37BtotalincluyeCLI,escrituras64bit yPOPFDidénticos; cambioúnicopost-restauraciónFLAGS.16paresIF1nuevospasan,128IF0anterioresnorepetidos. PITnuevopreparado8calificación/384medición,noejecutado. Candidatoanteriorreloadeliminationdistinto,negativosconservados. BancoMDLgeneracionescompilado23targetsROconobservadorv55yaaceptado,64roundsunbuffered8/128KiBFAT/NTFSpropios,nolanzado; seguimientosporhilo/frame/retornopendientes. TFcoordinador8422únicoesperaPID17780. RevisiónestáticadetectaNT4DB400B5limpiaTFguardado; bancopendientesóloarmaTFinicial,prediceposiblefalloinstrumental. No detenercoordinador,nocambiarsuEXE/protocolo/criterios. Si confirmado, r3rearm8TFsinrepetir8controlesnormalesaceptados; fuentes/buildercondicionalpreparados,nobuiltdespuésoldfalloaún. Noextrapolarhipótesisafallo delkernel/candidato.


## v57 checkpoint 2026-12-10T21:22:29.452843+00:00
Zero23same-size layoutaudited:24Bwindow no relocations/exportnames/ownedbranchentries; rawE8/E9/VA/RVAscans0butnotexhaustiveindirectproof.529Bbody,epilogue/v25activationhook andallcommonexternalCALLreturnPCs unchanged; noPEconstructed/written. Fournewstrongerlemmas(allSPpagecoverage, alignedDWORDsegmentbounds,source/argphysicalseparation)pass; priorqueriesnotreplayed, per-hitSPrange/alignmentnotcapturedandnotclaimed.31unparsedcanonicalMZresolved30NE+oneintentional128Bbadloaderfixture; nodirectPEcorruptioninferred,nothunkexclusionclaimed. FreshRAMexport-anchored10routebindingscorrectpreviousexploratorylabelmistakes; five scalarJMPskipCPUcompatprefix. PrioritizationandcrossOSmethodologydocumented, nootherOSbinary/offset/struct/certtransfer. MDL23targetbankEXE/analyzer/coordinatorprepared noVMstarted. OnlycoordinatorTFsession8422PID23884 WAITING_RESOURCE foreign12628; nochangesforeign. NextCPUoldTF→inspectanticipatedTFrearmissue→ifconfirmeddebug-onlyrecoveryreusingnormalcontrols→AddLargePOPpaged8→384→newMDLgeneration.0admitted,0integrated,0PEbytesreclaimed,Windowsglobalspeedupunmeasured.


## v57 checkpoint 2026-12-10T21:47:29.838495+00:00
NuevoPFNmismotamaño346B, ventana14BFA176..FA184: AND EAX,7 yCMP EAX,7 deimm8 aimm32equivalentes; eliminaAND EDX,FFFFF000 sinNOP y conservaSUBFA184+sufijo/PCsoriginales. Nuevolema8GPR/FLAGS/ram/guardpass; isomorfismo detailcompacto340+6 ycincolemasgenerales anteriores reusados,noqueryreplay. Original346BcoincideRAMnuevacohorte; candidatoSHAa12fe717b7567b3bd810e342be046911fc23bd945ffc90dd89dcb91f29731b41. BancoPITnuevopreparado4calificación→768medición, controlAoriginalsóloparanuevacomparaciónintercalada, candidatorecortado340noejecutado. SmokeUnicorn64llamadaspaginadaspasa; aúnnociclo386nativoasumido. MDLlookaside: doscontextosdistintosoriginalIoFreeMdlcheckdepth3<max4antespush,ejecutasegundo→primero finaldepth5con5nodosúnicos; secuencialsegundollegacallbackpoolreal(sinejecutarlo) aldepth4. Máximonopropiedadconcurrenterígida; nocorrupciónoriginalni falloatomicpush, noNT4scheduler/lifetimecert. Resultadospersistidosanteserrorconsoleflecha; verificadossinreplay. ÚnicoTF8422/23884espera12628;obligaciónrearmTFpredicha,noconfirmada.0admisiones/0integrados/0bytesPErecuperados.


## v57 checkpoint 2026-12-10T22:01:57.757976+00:00
PFNmismotamaño: rutaQSI pública/otrosclass hasta588C2 byte+PCidénticos, todosCALLreturnPCsoriginalessinmover. Guardselecciónprivadayfallbackseconservan;14BnodecodeCALLniRELOC. PreparadomapeopropuestoRO:eliminarid186máscara,sinreutilizarlo/duplicarSUB; guardsnuevos191..193; zero23LEAid190moverF2C6B→F2C6E3B. Nocambiartargetsprotegidosnireconfigurarcoordinadoractual. INT2E198Bcapturaoriginalen3EFD0,nativeFS30CLD/STI; enventananormalsincargaexplícitaDS/ES/SS, notransferirhipótesisderecargadesdeotroWindows; flatABI/actualcachesconservanobligaciones. LookasideinterleavingheadersoriginalesSize0noeraallocationcert; liftporfootprintaMDLválidosdescriptivosSize36/Flags8/ByteCount8192/backing120, nolecturaSize/header, sóloléeFlags6yescribeNext0. Resultadomax5>4seextiendesinreplay. Estadocandidatosnoadmitidos,únicoTFesperarecurso.


## v57 checkpoint 2026-12-10T22:08:11.358038+00:00
PFNmismotamaño: nuevomodelodelecturasnondeterministasporread, independientesentreaccesosemparejados;5paresfactiblesprobados/20inviablespersistidos. MismosPCs/kind/width/address/valueenhistorialdeaccesosydatos/GPR/FLAGS/retornofinal. Corolarioporinducciónacoplaescritoresdedatosentreaccesosconmapafísicoestable(cualquieraliasnoinyectivolow12). Noobservadoresderegistros/FLAGS/código, cambiodepermisos/traducción, IRQ/NMIqueloscapturan, MMIO/fallos/lifetimeoatomicidadMP. OriginalCLI/UPguardsintactos ynecesarios; ningunaguaranteefuerte inventada. ConsultasnuevasnofrozenRAMreplay. Siguencandidatosnativospreparadossinmedir; noadmisión/ISO.


## v57 checkpoint 2026-12-10T22:40:52.539794+00:00
MDLanalizadorrefactorpurecorrelación:latesthistorial vsactive ownershipseparados; retornodefreeantiguosólocierrasupropiageneración, no lanueva;freesposterioressinallocationobservadonorescribengeneracióncerrada.3escenariossintéticosindependientespasan(reuseantesfreeRET,overlapsinallocnuevo,censura/identidadinválida). EXE/criteriosguest/23targetsintactos; coordinadorMDLfuturoexigepassed+analyzerSHAantesdeprepararWORK. Fuenteantiguapreservada ybindingr2+qualifiedexecution. NMI:104BincomingTSSidénticos3capturas, puertatask58;dosHALslots54E8/54EC→43B4/441Csonwrappers8bitIN/OUToriginalesidénticosRAM. NohiddenTR, entregaIO/callbacksdisplay/Kd/bugcheck/returncertificados; noarbitrarionuevorangoR. OtraAddLargealternativacondicional49B:compact43 +dosstoreslocalesdisp32envezdisp8(+6);mismosops/datos/prologopri16B yRET3E456original, sinNOP ni solver/casosCPUrepetidos. Timingdesconocido; estudiarúnicamentetrascompact43positivo. ÚnicoTF8422esperaemuladorajeno segúnstatus; seguirhasta01:17:50UTC,cierre00:57:50UTC.


## v57 checkpoint 2026-12-10T23:02:06.847592+00:00
TF r1terminado/sellado/recogido:8normalespasan,8TFfallanúnicoeventoPC0 porNT4#DBclearTF400B5. Correcciónsólofiltroprivadorearmcadaevento ytelemetríaarrivedTF0/resumeTF1; r3EXE/cohortr2repitesólo8TFnoaceptados. Pasa584eventos:4seeds,77stepsref/69candidate,todosPC/REPiterECXEDI/8GPR/FLAGS/128Bcontextoigualesalfinal. 8controlesnormalesr1reusadosporhashnoreplay. DiferenciasdetrazaadmitidasenestedominioCPL3privado, nofullkernelKD/NMIcertificate. r2deltaWORKverifiedlatest, procesos/sesión30688recogidos. ÚnicoAddLargePOPcoordinadorsesión98450 esperandoemuladorajeno22040, sinmodificarlo. DespuésmediciónAddLarge8→384, PFNsame-size4→768 yMDL23targets; AddLarge49condicionalsolotras43positivo.0sistemacandidatosadmitidos/0PE/ISOmodificados.


## v57 checkpoint 2026-12-10T23:36:03.766589+00:00
Compare64nuevohypothesisone-bytehighmismatchskip-low-reload:noPIT:counterscohortev55sameL/H/S65356,Rmismatch0,ret65356; nocreditarahorroa65356entradascuandooptimizaciónafectaríarama0observada. OtraLEAshortcutSavedESP:233prefixesconPUSHFD/CLI/PUSHADpreservan[ctx+12]=ctx+32; soloescrituraexplícitaenctx+28.99firstExamplesRAMconcuerdan(noespropiedadcapturadaporhit). IdentidadcondicionalguardadaSAT/UNSAT; consultagenericaSATcontraejemplo.8controlesnormalesNT4selladosr1conSavedESPimagearbitrariamuestranoriginalfield74=seed+4≠ctx+36, reusadossinCPUreplay. No cambiarhelperpúblicocompleto porLEAincondicional, no bin/PITconstruido; sóloposibleespecializacióncondominioselección/costes/FLAGSintermediaspendientes. Generadorevidence-indexsoloresultadoscerrados,listadosconhash, sinleerRAMactivas. ÚnicoAddLargePOP98450esperandoemuladorajeno; noIRQ/NMI/privilegiosdebilitados. TFNT4r2pasó58477/69 yúltimoWORKdeltasellado; R53/Strict/ISOintactos.


## v57 checkpoint 2026-12-10T23:53:43.166733+00:00
La calificación nueva AddLarge POP pasó en Am386DX40: ocho filas, paginación real, suma64/acarreos, ocho GPR, FLAGS y pila. El coordinador único sesión98450 espera recurso para la medición384; no leer sus resultados parciales. Nuevo teorema de cuatro lecturas arbitrarias del epílogo y cuatro relaciones de fronteras de fallo pasan: sólo la segunda lectura tiene ESP candidato=referencia+4; no es certificado de recuperación NT4. Catálogo une procedencia/rutas residentes y conteos aceptados v55 sin sumarlos ni mezclarlos con v57. Banco DB nuevo sólo candidato43, dos casos control/edición; referencias originales aceptadas por hash, aún no ejecutado. Corregidas antes de ejecutar dos rutas de logs del coordinador PFN futuro que colisionaban con AddLarge; fuente previa preservada y cambio exacto verificado. Informe español provisional y scripts de cierre preparados, no cierre anticipado. Global y Descargas AGENTS comprobados; contratos y restricciones siguen vigentes. Candidatos admitidos0, integrados0, PErecuperado0, ISO nuevas0.


## v57 checkpoint 2026-12-11T00:15:48.107751+00:00
Seis cuerpos nativos completos, incluidos Push15B/Compare6450B, coinciden original/disco/RAM en tres capturas v57 cerradas. Contratos y rechazo SList v55 reutilizados por hash sin repetirlos. Análisis nuevo del GUI ya aceptado: PrepareWrite9749 entradas durante tres fases propias en2.90809925s del modelo,3352.3615entradas/s; AddLarge y PFN0 en esos tres intervalos, sin negar su actividad fuera. CAS privado:1027entradas del servicio=170ruta pública nativa+857ventana privada; no sumar frontiers ni atribuir ahorro a170nativas. Un mismatch fase0 en la frontera estable PrepareWrite se conserva: el filtro excluye antes de attempts; coherente con un gancho heredado/una activación/publicación, sin bytes por mismatch que lo identifiquen concluyentemente. Ninguno en fases GUI/DIB. Fallos offline del analizador (orden columnas y asumir cero mismatch) preservados antes de corregir; no hubo VM ni CPU/query replay. Observador futuro context-domain-observer-r1 compiladoSHAf55ae89bfa5db8ef768cbd4d7fdd6e0ff16d24936ba67888e376c4ca9c2783b3: cachéTR+predicados por hit de alineación/no-wrap/SavedESP. SIN CALIFICAR NI EJECUTAR; no atribuir predicados nuevos a201497entradas viejas. Único coordinador AddLarge98450 continúa WAITING_RESOURCE para medición384 después de calificación aceptada.0admitidos/0integrados/0PErecuperado/0ISO nuevas; contratos intactos.


## v57 checkpoint 2026-12-11T00:37:38.230800+00:00
Nuevas mediciones nativas cerradas: AddLargePOP43(384muestras)~2ciclos, PFNmismotamaño346(768)~2en4celdas, AddLargePOP49mismotamaño(384)~2; todosgatespasan. DBPOP2casoscandidato pasancontrolA1/B77 yediciónA0/B1, igualreferenciaaceptadaporhashsinreplay. NuevaENTER20mantiene529bytes eliminando12zeros:ENTER160,0+XOREAX/MOVESIadelantadosalhueco5B, MOVECX,EAX/MOVCL15; CALLnextmismoPC/retorno/residuo ytodoelsufijoF2C71idénticos.256pareshelper+320scalar,2lemasnuevos yleyesanterioresreusadaspasan; aliasnegativopreservado.384PITmuestrasahorran62.98809/62.99627ciclos; RAMfinal128B/36B/529Bexacta. ENTERfaults/lecturaanticipada/TF/KD/NMI consumidorespropiosabiertos, notransferirTFzero23. MDL64rondasFAT/NTFS8/128KiBpasan,76490eventossincap/headerfail;439generacionesidentidadválida/400freereturns;26155eventossinidentidadcalificada.36reuseUNRESOLVEDtienenfree-entrybrutoconidentidadnocalificada, noasociarautomáticamente.907alloc/freebrutosbalanceadosnoeslifetimecert. PFNcoordinadororiginalfallóWinError5publicandoestado trascalificación;fuente/estadopendiente/errorpreservados,originalPIDcerrado. Recuperaciónsólomediciónpendientepasó; noqualreplayniapprovalbypass. NuevoobservadorTR/per-hitalign/no-wrap/SavedESPpasacalificaciónLTRcachévsGDTmodificado+noFlat+neutralidadROMantigua bajoobservadornuevosólo. Únicocoordinador5013ejecutaperfilNT4dominioantes00:37:50sinmodificarcandidato.0admitidos/integrados/PErecuperado/ISO; contratosintactos.


## v57 checkpoint 2026-12-11T00:52:05.787406+00:00
El perfil nuevo de dominio terminó, fue sellado y recogido. Sus 201535 entradas tienen properties65535: relación de fuente/pila, CPL0/IF0/DF0, segmentos planos válidos, traducciones presentes, alineación DWORD, intervalo sin wrap y SavedESP=source+32. TR observado de la caché: selector0x28/base0x8001D000/límite0x20AB/access0x8B; calificación distingue TR de GDT modificado. RAM del twin32MiB y ciclos exactamente iguales al control sellado. Nuevo reparto: kernel113027, WIN32K87766, NTFS742; todos los llamadores observados clasificados con binding PIC nuevo, sin excluir indirectos no observados. No sumar con la cohorte anterior201497. Composición zero23 aplica los predicados nuevos a lemas condicionales existentes sin resolver consultas aceptadas otra vez; no transfiere ese argumento de prólogo aENTER20 ni certifica NMI real. RF/TF conservan límites previos; flags de first_example no son histograma por hit. Último WORK: context-domain-profile386-r1, deltaZIP SHA b4b211fcef3505b61e6472c7fbe5b1eb780da75f5eb9a757faa8d31930a744c9. MDL válido:375pop no vacíos/64pool alloc;336push free/64pool free.48callbacks brutos conservados fuera de unión calificada;39estados sin free unido no son conclusión de fuga. Auditoría PE de helper: debug stripped,0directorios FPO embebidos; no excluye consumidores externos/unwind de prólogo. Se conserva el negativo SavedESP genérico. No quedan coordinadores propios activos; no se lanzan más experimentos nativos. Cinco candidatos positivos acotados,0admitidos/0integrados/0PErecuperado/0ISO. Cierre0057:50 y fin0117:50UTC.


## v57 integridad de cierre 2026-12-11T01:08:58.751826+00:00
El cierre verificó por CRC y reconstrucción completa los tres discos WORK; coinciden con context-domain-profile386-r1. Se verificaron los cuatro módulos y seis referencias/fuentes protegidas, incluida la ISO v25, y los 2842 artefactos del recibo padre v56. CURRENT-STATE e INTERRUPTIONS conservan sus prefijos exactos; AGENTS v56 está archivado exacto y el AGENTS activo conserva el prefijo v57 del primer checkpoint CAS (17:28:36UTC). Informe español y 29 enlaces locales comprobados. Inventario final: cinco candidatos positivos acotados, cero admitidos/integrados/bytesPErecuperados/ISOnuevas. No quedan emuladores ni coordinadores propios activos; no se alteraron procesos ajenos. La sesión sigue activa hasta01:17:50UTC únicamente para revisión y sellado final, sin nuevos experimentos.


## v57 fin de la sesión de ocho horas 2026-12-11
Finalizó la sesión autorizada17:17:50UTC10dic–01:17:50UTC11dic2026 (13:17:50–21:17:50Caracas10dic). Resultados detallados en performance-v57/INFORME-v57-ES.md. ENTER20same529~63ciclos,zero23same529~51,PFNsame346~2,AddLarge43/49~2 bajo bancos del modeloAm386DX40; no aceleración global integrada ni silicio. TF NT4 CPL3prefix584eventos77/69continuidad correcta; no transferir aENTER/KD/CPL0/NMI. Nuevocohorte201535predicados porhit65535 yTRcache28/base8001D000/limit20AB, llamadoresobservadosresueltos; anterior201497separado. MDL64rondas pasan,76490eventos;439generacionesválidas/400freereturns,26155sinidentidadcalificada;36reusesconfreebrutonocalificado,907/907brutosnoesvidaútilcertificada. 0candidatosdesistemaadmitidos,0integrados,0bytesPErecuperados,0ISOnuevas. Performance-R53/Strict/ISOv25/referencias intactos, cierre deCRC/reconstrucción/WORK/módulos/padres verificado. Todos los coordinadores propios cerrados y recogidos, lock ausente; no procesos ajenos modificados ni trabajo futuro programado. Checkpointfinalyrecibo se sellan inmediatamente después; no modifica las obligaciones pendientes ni las presenta como investigación universal completada.


## v58 inicio autorizado 2026-12-11T02:32:15.741639+00:00
Sesion02:28:49UTC a10:28:49UTC11dic2026; cierre desde09:58:49UTC. Recibo v57SHA38cf931497821faa51f1f040e32c99606bff722035b26e3fe432cee1eb52e1b8 identificado, documentos padre copiados exactos. Verificacion completa2454artefactos/deltaWORK/referencias pendiente antes de preparar VM. Prioridad ENTER20 y zero23, sin repetir bancos aceptados ni relajar contratos.


## v58 continuidad verificada 2026-12-11T02:38:32.216087+00:00
Recibo v57 completo:2454artefactos,835blobs CAS de checkpoint final,3discos reconstruidos iguales aWORK,4modulos y6referencias/fuentes protegidas. Ninguna restauracion ni replayCPU/PIT/OS/SMT. Primera obligacion nueva: semantica ENTER386 y limites de pila/recuperacion, conservar medidas planas aceptadas.


## v58 ENTER contracts and metadata reader 2026-12-11T02:50
Padre2454/WORK3/referencias verificados; banco ENTER SS/reinicio preparado8casos, sin NT4discos ni PIT. Coordinador ENTER-semantics-resource-wait propioPID25920 espera86Boxajeno14132 sin tocarlo. Preflightv58 registra solo en v58; originalbuilder archivado con hash previo, ROM intacta. Metadatos MISC corregidos por lector nuevo: UnicodeBYTE0, reserved003a00, ASCII exe\ntoskrnl.dbg; v57inmutable. Presencia deDBG/compatibilidadunwind no inferida. Preparar TF ENTER20 propio, reutilizar controles y referenciazero23 anteriores por hash. No candidato admitido ni integrado.


## v58 checkpoint contracts 2026-12-11T03:13
ENTER20:CPL3 TF bank8candidate-only cases prepared, expected66steps; prior77step reference reused by hash. Early argument/CALL spill3new nonvacuous proofs. Metadata MISC reader corrected without changing v57. Original/resident RTL consumer CFGs bound: CaptureStackBackTrace2instructions, GetCallersAddress11, RtlUnwind114; transitive SEH/KD/NMI remain scoped. MDL diagnostic29host gate cases pass, new private observer b49e8a71 compiled,14synthetic native gates and32call twin prepared but not executed. ENTER coordinator waits foreign86Box14132; no WORK mutation/admission/integration. Budget~5.482GB,free~294.11GB.


## v58 avances de contratos 2026-12-11T03:36
Nuevas pruebas:233prefijos conocidos del llamador conservan argumento escrito, marco/source y separacion de spills;3consultas nuevas pasan. CompareExchange64 reasignacion EBX/EBP:50a47B,3rutas normales y3trazas ordenadas probadas con alias fisicos; contraejemplo SS/DS no planos conservado, sin beneficio temporal medido. SList JECXZ nuevo descartado en cribado analitico:17a17B y coste nominal+6ciclos, sin campañaPIT. Banco NT4 CPL3 propio preparado:12casos normal/AV de argumento, tresversiones original/ENTER20/zero23, pila32KiB y SEH/TIB propios restaurados; r1noejecutado retenido y r2captura contexto transitorio. Oraclepredice fallos40/10/43 y estados diferentes, recuperacionnativa pendiente. MDL:hipotesis independiente de procesos APC adjuntos; getters NT4 usan K+44 frente a CID+1e0, IoThreadToProcess usa+22c; no atribuir todavia los26155eventos antiguos ni cambiar identidadaceptada. Coordinador ENTER espera86Boxajeno; WORKintacta y admisionvacia.


## v58 identidad de propietario y continuacion 2026-12-11T03:53
Campos ligados independientemente al NT4 original/disco/RAM: IoGetCurrentProcess usa currentK+44, CID PID/TID +1e0/+1e4, IoThreadToProcess +22c; attach local escribe+44. Hipotesis sobre26155eventos antiguos no convertida en causa. Esquema separado NT4-owner-58:22controles host, clave conservadora16+3frontieras coherentes, casos ambiguos/conflictos censurados. Observador nuevo42b0b61e compilado en privado con1178entradas compartidas sin cambios antes/despues; calificacion nativa pendiente. Fixture17casos preparado incluyendo adjunto valido y propietario invalido; protocolo de observacion MDL reutiliza64rondas funcionales para medir identidad nueva, sin mezclarcohortes ni modificarp44. Cola ejecutable futura run_native_owner_contract_batch_v58.py; variante anterior preparada queda sin ejecutar. WORK permanece igual al cierre v57; ningun candidato admitido/integrado, ningunPIT aceptado repetido.


## v58 manifiestos y entrada de excepciones 2026-12-11T04:25
Manifiestos PE calculados solo en memoria parazero23/ENTER20:25/37bytes reales cambiados incluido checksum; tamaño,imports,exports,relocs y latehookoriginal iguales; hashsteadyhelper coincide con candidatos aceptados, ningunPE escrito. BancoCPL0taskgate24casos preparado(IF0/1,tresversiones,4semillas), consumidor no vacio leeTSS/contextoyretornaIRETD/NT; INT2software no certificaNMIpin/HAL/KD. Error ordinarioKeystone rep movsd ambiguo corregido conoperandosexplicitos; fuente/errorprevios guardados, ningunaVM habiaarrancado. RutasIDT1/3 originalesNT4 ligadasstock/disco/RAM;14RAM=disco y prefijoleido192B alcanza unaCALLadaptada, aunporclasificar; no inferir queprologo seaadaptado. PropuestaR53+adopcion+aclaraciondeusuario releidas:sinidentidad depasospero consumidoresnecesarios/recuperacion deben cerrarse. Ownershipdepila siguebajopruebarelativa: no cambiar dominio ni forzaradmisiones. Recursoajeno14132continuaocupado; coordpropio unicoWAITING_RESOURCE.


## v58 primer resultado NT4 ENTER20 y negativos 2026-12-11T04:51
ENTER-semantics primitive386-r1 cerro8casos;4sinfallopasan,4confalloc/reinicio conservanRF y casoENTERallocfaultaenPUSH14204envezENTER14200. No criteriosrebajados, no certificadoRF/SSgeneral. Clasificacion y fuentesactuales del arbolcorrecto86box-eisa-master-local guardadas. Nuevos4lemas compuestos del prologorealCPL0 pasan usando offsetslocales+inyectividadfisica; consulta conjunta anterior guardfallido conservaSMT y clasificacionindividualNO_SERIALIZADA, no convertir enUNSAT. ENTER-TF386-r1 NT4real:8casoscandidato nuevos pasan,4normales+4TF,264eventos(66pasos), referenciaoriginal77porcaso reutilizada porhash;8GPR/FLAGS/contexto/fuente/retorno correctos enprefijoCPL3 propio. Delta882176B CRC/reconstruccion/discos verificados. WORKactual performance-v58/ENTER-TF386-r1-compact-checkpoint.json. Coordinadorunico27068 espera86Boxajeno29640antesbancoAVargumento. Nadaadmitido/integrado, no ISO, no PITrepetido.


## v58 recuperacion NT4 AV 2026-12-11T05:13UTC
Banco prefix-argument-AV386-r1 cerrado:12casos propios,6normales/6AV,original/ENTER20/zero23 y2semillas,todos pasan. FaultPC40/10/43 porversion,GPR/FLAGSdefinidos/contextotransitorio previstos; handler repara solo permisos propios,contextoOSnoeditado,TIBrestaurado. Delta806381B SHAeff269783fa3abfae4e162f41f800f1507ae071d3f01aee86fb3b747bc11131e CRC/reconstruccion/discosverified. WORKlatest prefix-argument-AV386-r1-compact-checkpoint.json. Coordinadorunico27068esperaajeno13432para24taskgate. Instruccionesglobal/Downloadsreleidas; ventana02:28:49-10:28:49UTCsinextension. Nadaadmitido/integrado.


## v58 prioridad de espacio recuperado CMPXCHG/XADD 2026-12-11
Nueva preferencia explicita del usuario:si se recuperan bytes reutilizables enPE, priorizar rutinas CMPXCHG/XADD locales enmodokernel ydrivers para reducirtrampolines. Interpretaciondeimplementacion386:respaldossoftwarecompatibles locales, sin ejecutar opcodesno386 porrecolocacion. MantenerseleccionCPU,FLAGS,atomicidad,permisos,excepciones,publicacion yrecuperacion. Primero demostrar propiedad/referencias ybytesPErealmente libres; compactaciondecuerpo noesespacioreutilizable. Evaluar distancia/alcanceCALL, costesdefetch/alineacion, fanin yfrecuenciaporllamador; no reclamar ahorros porprefijosomitidos0. Esta prioridad noadmite candidatosni altera referenciasprotegidas,contratos,duracion02:28:49-10:28:49UTC ocola nativaactual.


## v58 aclaracion in situ CMPXCHG/XADD 2026-12-11
El usuario aclara que quiere secuencias de instrucciones semanticamente equivalentes a CMPXCHG/XADD en los propios sitios/bloques cuando se libere espacio suficiente, reorganizando codigo para aprovecharlo y eliminar trampolines. Esta aclaracion sustituye la interpretacion previa de priorizar pequenas rutinas locales. Evaluar expansion inline y redistribucion local/modular; preservar estado definido,FLAGS,atomicidad,interrupciones,permisos,fallos,recuperacion,referencias,seleccionCPU y metadatos. No confundir identidad final aritmetica con todo el contrato, ni bytes compactados con PEreutilizable. Primero identificar espacio realmente libre y referencias entrantes; nadaadmitido niPEreescrito por esta preferencia. La ventana ycoordinador actual sigueniguales.


## v58 reafirmacion funcional del usuario 2026-12-11
El usuario reafirma que no busca depuracion exacta de Microsoft:conservar FLAGS requeridas,atomicidad yfuncionalidad. No usar diferencias de cantidad de pasos,EIP orepresentaciontemporal como rechazo. Pruebas de excepciones/depuracion tienen finfuncional:detectar corrupcion,perdida deFLAGS/atomicidad orecuperacionincorrecta; no fidelidad observacional absoluta. Priorizar equivalencia ybeneficio de rutasactivas e inlining solicitado cuandoexistaPEreutilizable. Performance-R53 yStrictseconservan; nobarrera nueva de identidadexacta niobligacion universal inventada.


## v58 checkpoint de seleccion y retorno CPL0 2026-12-11T05:34UTC
Se probaron dos ramas del retorno original CPL0 de NT4: siete GPR, ESP=frame+0x74, lista SEH y EIP/CS/FLAGS de la imagen posterior al manejador. Se permiten ediciones del manejador; no se exige el mismo estado temporal. CFG local del despachador:241 instrucciones originales disco/RAM,20 llamadas explicitamente pendientes. Seleccion exacta de18 combinaciones excluyentes en2 cohortes, Pareto robusto y sensibilidad por bytes/cambios de prologo/RET; original es la unica opcion publicable actual, proxies no son aceleracion OS medida. Banco propio de kernel preparado normal6/TF6/BP6 con control normal como prerrequisito; drivers privados i386 RX, importaciones NT4 y checksum verificados, sin VM iniciada ni kernel optimizado. Dos fallos ordinarios de preparacion retenidos: snapshot Normal eliminado por optimizador y exportacion ZwFlushBuffersFile ausente en NT4; corregidos antes de cualquier carga. Preferencia nueva del usuario: secuencias inline CMPXCHG/XADD y redistribucion de espacio suficiente, no solo rutinas locales; no fidelidad de depuracion exacta. Cola nativa previa sigue unica y espera emulador ajeno. Ventana sin cambios.


## v58 taskgate y prioridades inline 2026-12-11T05:44UTC
Banco taskgate-prefix/cpl0-r1:24/24 pasan en Am386DX40, tres versiones/cuatro semillas/IF0-1, consumidor no vacio de TSS y contexto, retorno de tarea nativo. Cada version comprobada segun sus temporales propios y contrato final igual; INT2 software no entrega fisica NMI ni HAL deNT4. MDL-owner gates completo17casos, marcador58d1d00d; twin neutralidad pendiente, no observador nuevo admitido aun. Ranking nuevo liga201535entradas a66llamadores distintos con bytes actuales disco/RAM:ntos113027,WIN32K87766,NTFS742. Top5=66.0004porciento,top10=88.5365porciento. No es frecuencia universal ni ahorro medido. Descubierto en el lector inicial que v14 no localiza ya el opcode de bucles XCHG optimizados v15; fallo conservado y binding corregido a metadatos v15 + bytes actuales sin revertir mejoras. Nueva hipotesis EA: sustituir MOV EDI,0/MOV EAX,[frame+reg]/ADD por MOV EDI,[frame+reg], con codificacion extendida y PUSH inm32 para conservar tamano y PC de CALL; prueba/medicion pendientes, no PE escrito. Coordinador27068 unico espera23904 para twin.


## v58 EA XADD y criterio funcional 2026-12-11T06:05UTC
Nueva EA del XADD NTOS original356d4: cinco instrucciones a tres en18bytes,87byte selected fallback y helper529sin cambios. Tres consultas nuevas no vacuas pasan:8GPR/memoria/FLAGSnoaritmeticas aCALL, traza de datos ordenada y estado completo tras primerSUB del helper que redefine6FLAGS. CALLF7343/retF7348 yspills preservados. Alternativa EA11 solo potencial7bytes cuerpo, noPElibre. Banco nuevo preparado qual8+PIT384 conA/A/B/B, n256/1024, helper original y preflightv58; sin medir todavia. Futuro coordinador unico run_post_owner_optimization_batch_v58.py: tras finalizaractualMDL, normalCPL0,EAqual/PIT,TF/BPpropios; versionesanterioresnoejecutar. Correccionpreparacion de conteotextual guardada; scripts/ROM/analyzer/helper ligados porhash. Driverspropios preparados con guest-files-absolutes corregidos antes de ejecucion. CRITERIO-FUNCIONAL-Y-REVISION-PRIVADA-ES.md reafirma no exigir pasos/EIP/temporales iguales; identificar consumidores necesarios delD, no requisitosuniversales inventados. Coordinadoractual27068espera23904paratwinMDL. Nadaadmitido/integrado/PEreutilizado.


## v58 MDL cerrado y esquema EA231 2026-12-11T06:27UTC
Cola anterior27068 completo y recogido; MDL-owner386-r1 paso64rondas,76335eventos,645generaciones y517retornosfree. Comparacion de parsers sobre exactamente esa misma traza nueva:legacy440/403,owner645/517; todaslas generacioneslegacyconservanpuntero,tiempos,identidad yheader. Nuevaidentidadrecupera3923eventos legacyreason17(fase0sin delimitacion), noactualiza26155antiguos. Rechazosrestantes21976:21293birth0delprocesoSystem originalexportado PsInitialSystemProcessRVA518c4 ->ff0e5760 PID2;683APCpid0sin leer camposposteriores. No calificarlos automaticamente niinterpretarestadossinfreecomofugas. DeltaWORK880861Bverificado. Nuevo y unico coordinador28716 sesion12471 run_post_owner_optimization_batch_v58.py esperaemuladorajeno24020antesnormalCPL0; noeditarlo. EsquemaEAampliadoa231sitios con7pruebasnuevasen total(3instancia+2schema0+2desplazamiento); cobertura184957entradas201535, potentialcompact1608bytes distribuidos, actualPEreutilizable0. Nooperacionesaceptadasrepetidas, nocandidato integrado.


## v58 recuperacion del cargador y auditoria de inicializacion 2026-12-11T06:46:03.040419+00:00
El control kernel-prefix-mode0386-r1 no ejecuto casos: StartService error3(ruta no encontrada), sin diario kernel,0eventos; analisis negativo conservado. Loader path ASCII verificado con separadores simples; C fijo no es prueba de SystemRoot. Nuevo cargador r2 resuelve GetSystemDirectoryA, comprueba existenciaSYS y registra ruta real. Drivers87/134bytes y criterios originales intactos. Delta fallido883777B SHAbb114c80c3956530fec133a2732b959768c8383af0c18c6668771cb2de5c40a8 verificado. Coordinador28716 cerrado y recogido; nuevo unico3304 sesion52543 espera21604 para mode0386-r2, luegoEAqual8/PIT384 yTF/BP noejecutados. No editar coordinador activo ni lanzar los preparados anteriores. Auditoria de inicializadores actuales: manifestv25historico no coincide con imagen e0cb, no usar196B como alcanceactual. CFG temprano87instr/late72, tablasactuales36/273registros; dosXCHG de adquisicion/liberacion conservados. Blueprints zero23/ENTER conservan bytes de codigo/tablas,checksumPEvalido y ningun registro de inicializacion pisaR(inclusochecksum). Censo inicial fallido por cola externa y por esperar soloXCHG1 guardado antes de corregirlector. DP espacial porPE: escenariohipotetico sincreditar reclamaciondeoldstubs cubre8sitioskernel105014entradas y2NTFS354; WIN32K68bytespotenciales nofinancian una copia completa conguardas. No es colocacion real ni ciclos medidos; PEreutilizableactual0.


## v58 control CPL0 y medida EA 2026-12-11T07:14:40.207671+00:00
Kernel normalmode0386-r2 pasa6/6:original,ENTER20,zero23,2semillas,8GPR/FLAGS/contexto/fuente/pila/SEHrestaurados. Ruta realD:WINNT/System32; cargador r1C fijo era causa, driverigualhash. EAqual8paso yPIT384positivo: n256 mediana2.02976 CI[1.96429,2.02976], n1024mediana1.99702 CI[1.99702,2.00521]; A/A-B/Bp95.09494/.01637ciclos. NoesgananciaOSintegrada. NuevoFLAGSmerge Booleano((F&~m)|(N&m))=F^((N^F)&m),m8d5:2pruebasnuevasincluyen tailrealXADDall8GPR/FLAGS/RAM/return conaliasfisico;1escrituraprivada menos. Variante16Bmismahuella ycompacta12B:unidad87a83, ambasCALL/spillsconservadosporbisimulaciondecodificada sinrepetirSMT.231sitios:924bytescuerpopotenciales; conEA1608 suman2532solo potenciales, actualPEreutilizable0. Preparado banco combinadoEA+FLAGS83con4controlescandidato y384PITnuevos; no medircomo sumadeahorros. Coordinador3304 sesion52543 ejecutaTFkernel mode1386-r2, nocambiarlo.


v58 CPL0 continuidad y ahorro combinado 2026-12-11T07:52UTC
Normal CPL0 NT4 pasa6/6; nuevos bancos BP6/6 y TF6/6 con424eventos(77/66/69 porversion ysemilla) pasan continuidad propia, FLAGS,GPR,contexto,fuente ySEH. Fallo TF anterior ocurrio encontroloriginal: compilador elimino Active=1 no volatile; negativo yRAM conservados. Nuevo callback volatile calificado enbytesactivacion/reset ypayloadiguales; sin repetirnormalaceptado. Combinado EA+FLAGS83 frentea87:4controlescandidato pasan,384PIT nuevos positivos,medianas n256=3.0119043(CI2.9464281..3.0446424),n1024=2.9955353(CI2.9955353..3.0119043). No sumar conEAaislada ni presentarlo comomejoraOS. Compactacion4bytes porunidad,2532cuerpopotenciales conjuntos,PEreutilizable0. Coordinadores3304,2512,23520 finalizados y sesionesrecogidas; ningun coordinador propio activo. WORKlatest kernel-prefix-TF-async386-r1-compact-checkpoint.json,delta840558B CRC/reconstruccion/discosverificados; NTOS originalintacto. Instrucciones globales/Downloads/proyecto releidas; reiteracion usuario sobre noidentidad de depuracion aplicada sin alterarcontratos. Revision de admision acotada zero23/ENTER continua; ninguna imagen optimizada admitida/integrada.


v58 Compare64 medida sin beneficio y coordinador cerrado
Compare64 regalloc50a47:12controles nativos nuevos(3rutas x2semillas x2versiones) pasan.384PIT de ruta success realmenteobservada:mediana0ciclos enn256 yn1024;CI[-.06547618,0] y[-.01636905,.00818452];noadmitir ganancia develocidad. Tresbytes solo potencial cuerpo. Fallo preparacionsintaxis r1 y coordinadorr1rutanormalizada mal conservados; qual12aceptado reutilizadosinreplay, medicionr2unica completada y sesion17140recogida. Todos coordinadores propioscerrados, WORK sigueultimoTFasync840558B. Continuar cierre funcional acotado y referencias inline; no identidadde depuracion.


v58 full helper NT4 y recuperacion SEH 2026-12-11
Nuevo banco completo529B de helper en copias propias de pool nonpaged, solo3campos tipados reubicados(PIC y2CALL nativas), sin parchearNTOS. Full-helper-kernel386-r1 cerrocon bugcheck1E/C0000025 en primer errorRO del ORIGINALversion0: handlerpropio intentoContinueExecution sobreExRaiseStatus no continuable. Fuente originalRtlDispatchException35086testflags1/35092status/350A8raise/350ADcoincideconbugcheck. NegativoRAM ydelta918122B CRC/reconstruccionpreservados. Recuperados solo12registrosnormales completosdesdediarioenRAMcerrada:12/12 pasanall8GPR/FLAGS,36Bfuente,128Bcontexto,target yalloc/free; artefactoauditporhash. NuevodriverR3 usaRtlUnwindoriginal a framepropio, no borraFlagsnoncontinuable,noContinueExecution; reutiliza12controles ypredeclara48casos restantes(id12..59). Coordinadorunico full-helper-kernel-r2-resource-wait.json activo, sesion38291; nocambiarlo. DP actualizadoEA+FLAGS potencial2532B:kernel1386/NTFS330/WIN32K112 permitenrelajadamente13/3/1copiesinline cubriendo109202/491/25025entradasobservadas; todaviaPEcertificado0 ycontiguidad/referenciasnocerradas. Compare64 mediana0negativointacto.


v58 full helper60 cerrado y XADD nativo preparado 2026-12-11
Fullhelper529B:48restantes pasan usandoRtlUnwind nativo,36errores AVno continuables capturados conflags1preservado+unwind2,sinContinueExecution. Con12normalesrecuperadoscalificados suman60casos/3versiones; todos8GPR/FLAGS,128Bcontexto,target/pila/fuente,alloc/free ySEH pasan. Addendumliga3copies529enRAMfallida yreceiptantesdeejecucionexactos a3campos tipados; controles12norepetidos. UltimaWORK deltafull-helper-kernel386-r2=897097B verificado, driverunloaded/poolfree1/VMfree/serviciodeleted1. NMI cadenaactual ligadastockdiscoReloc/RAM350instr localesHALdisplay->VideoPortreset->S3reset; transitive/HWlimitesexplicitos. FallolectorHALabsoluto/RVA conservadoycorregido,sinCPUreplay. Nuevo banco60 deunidadXADD completa original87/EA87/EA+FLAGS83 conhelperNTOSreal,3dominiosRAM y2ROIF,4casosaritmeticos. Coordinadorunico25660/sesion15705 atomic-kernel-resource-wait.json ejecutando; nomodificarlo ni duplicar. NoPITreplay ni NTOS optimizado integrado.


v58 cierre verificado y deteccion tardia del plazo 2026-12-11
Ventana autorizada02:28:49-10:28:49UTC11dic(22:28:49-06:28:49Caracas). Detecciontardia11:26UTCduranteanalisis/preparacionoffline; ultimo intento gap4rechazadopor guardhorario, ningun experimento nativo nuevo iniciadofuera deventana. No reinterpretar esto como extension autorizada. Todos coordinadorespropioscerrados/locks ausentes. Helpercompleto60 pasa(12reusados+48nuevos) conMM/raise/unwind originales; XADD60 todosoutputsfuncionales pasan,negativodecontextopostretorno1conservadoyclasificadocomomuestreofueradelavida; nuevoTF6/952eventos pasa128Bcontextovivo,160/158/158pasos porgrupo. EA~2ciclos ycombinado83~3ciclos medidos; Compare64mediana0. MDL128sinfreejoined tienen128candidatosfreebrutosnoidentificados(27reason5,101reason12), no cerrarvida niprobarfugas. Gap4layoutpreparado/nomedido/PEreutilizado0. UltimaWORK atomic-kernel-TF386-r1compact941891B,CRC/reconstruccion/discos3/modulos4/protegidos6/padre2454verificados. Nadaadmitido/integrado/ISO nuevo. No reanudar runners ni trabajo futuro sin nueva autorizacion.
