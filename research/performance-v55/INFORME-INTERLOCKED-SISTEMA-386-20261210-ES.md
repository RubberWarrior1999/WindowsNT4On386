# NT4 Performance v55: rutas Interlocked activas en 386

Sesión autorizada: 10 de diciembre de 2026, 02:23:20–07:23:20 UTC.
Este informe reúne resultados de la sesión; el recibo final fija el estado de cierre.
Perfil Performance-R53 conservado. Strict y las referencias protegidas conservados.

## Resultado principal

Se identificaron los respaldos nativos de NT4 que el arranque selecciona en el
386 y se separaron de las adaptaciones ya existentes. Se contrastaron bytes
originales, bytes instalados y bytes residentes. La selección residente cambia
materialmente qué instrucciones merecen optimización: varios prefijos presentes
en disco ya quedan fuera del camino habitual después de inicializar.

Se midieron dos mejoras de componente: aproximadamente **60 ciclos** al reutilizar
el cache positivo del detector de CPU y **4 ciclos/3 bytes** al eliminar una
recarga redundante de AddLargeInteger. Sus diferencias observables de depuración
impiden aprobarlas como sustituciones incondicionales. No hay parche nuevo
admitido o integrado, ni ahorro de API o de sistema confirmado por v55.

El reposo medido reduce además la prioridad del primer candidato: 59 entradas al
detector durante 120.006 segundos. Aplicar el ahorro aislado daría unas
29.50 ciclos/s, el **0.00007375 %** de un núcleo de 40 MHz. Es una estimación
de componente, no un ahorro integrado ni una atribución exclusiva a un hilo.

## Procedencia y selección efectiva

Las fuentes históricas UP, MP y NTDLL se recuperaron de los extents retenidos de
la ISO mediante coincidencia completa de hashes históricos; no se restauraron
medios completos ni se alteró el archivo de respaldo. Esto acredita continuidad
con las fuentes conservadas del proyecto, sin añadir una certificación externa
de autenticidad del proveedor.
Los recursos de versión identifican build 4.0.1381: revisiones UP/MP 7265,
NTDLL 7212, HAL 164 y KERNEL32 normalizado 7095. Son metadatos de las fuentes
conservadas; no se infiere un Service Pack sólo de esos números.
[Registro de versiones](historical-source-version-metadata.json).

| Elemento | Procedencia y selección observada |
|---|---|
| SListPop y SListPush UP | Cuerpos originales NT4, idénticos en fuente, disco y RAM. |
| CompareExchange64 y AddLargeInteger UP | Cuerpos originales NT4, seleccionados por saltos que escribe la inicialización original. |
| Exfi386 Increment/Decrement | Originales NT4 disponibles, suma/resta en memoria y retorno del signo/cero codificado; cero entradas observadas en la cohorte final. |
| Cuatro redirecciones CX8→386 | Selector original NT4: comprueba CPU/función CX8. Se observaron sus ocho escrituras de arranque. |
| Cinco Interlocked escalares del kernel | Adaptaciones previas. La activación v25 vuelve a dirigirlos directamente al cuerpo compatible. |
| KERNEL32 Exchange | Adaptación previa; en 386 selecciona XCHG, dejando CMPXCHG fuera de esa rama. |
| KERNEL32 Increment/Decrement/ExchangeAdd | XADD originales asistidos por el manejador #UD existente. |
| KERNEL32 CompareExchange | Puente de syscall previo; la ruta rápida residente ya estaba en la referencia protegida. |
| NTDLL secciones críticas | LOCK INC/DEC originales activos; TryEnter usa CMPXCHG asistido. La rama spin CMPXCHG disponible no apareció en la muestra. |
| HAL UP | Archivo entero igual a la fuente histórica conservada. Las rutinas UP de spinlock no se deben interpretar como contrato MP. |

Los seis cuerpos nativos completos comparados están registrados en
[native-complete-CFG-extents-r3.json](native-complete-CFG-extents-r3.json), con
procedencia en [native-fallback-origin.json](native-fallback-origin.json).
La revisión r3 corrige el rango previo de SListPush: los 15 bytes, incluidos
ambos operandos de RET imm16, coinciden en fuente/disco/RAM. La revisión anterior
de 14 bytes omitía el último cero del inmediato; los contratos normales y el
oráculo ya usaban la instrucción completa. El payload y la ROM privados también
se contrastaron en su extensión completa, sin repetir pruebas funcionales.
Los saltos de inicialización originales figuran en
[stock-CPU-selection-binding.json](stock-CPU-selection-binding.json).
La [vinculación de la cohorte final](final-cohort-resident-binding.json) contrasta
con la misma RAM usada por el ledger: 12 rangos del kernel, cinco redirecciones
escalares y 51 ventanas de funciones de usuario coinciden; no hubo ventanas
inaccesibles o rebasadas entre las examinadas. No se convierte esa captura en
una certificación de todas las épocas de memoria o todos los módulos.

Hay dos cambios residentes distintos. NT4 escribe sus cuatro saltos nativos;
la adaptación v25 instala posteriormente sus redirecciones escalares. Esta
segunda activación restaura también el epílogo de PrepareWrite, sustituyendo el
salto instalador del disco por POP EDI/ESI/EBX y MOV ESP,EBP. El análisis se rehízo
con ese CFG residente. Optimizar el prefijo de guardar/restaurar contexto que ya
queda puenteado se descartó: no produciría el beneficio habitual que sugería el
desensamblado del disco.

El CAS privado real entra primero en la ruta rápida. El antiguo contador del
worker completo sólo medía su respaldo, no el total de CAS. Se conservó la
interpretación inicial y su corrección, sin convertir un conteo de uno en una
afirmación de inactividad de toda la API.

## Garantías y fronteras

| Ruta | Garantía identificada y límite |
|---|---|
| SList UP | PUSHFD/CLI protege las operaciones sobre cabeza, Next y contador frente a participantes enmascarables del mismo CPU. Requiere datos/pila residentes y vivos. Push conserva EAX; sus escrituras temporales de pila forman parte del comportamiento. |
| Compare64 UP | Lee desired/comparand antes de CLI; compara y actualiza target dentro de CLI. Los argumentos deben permanecer estables. Restaura las flags de entrada; no hereda la semántica de ZF de CMPXCHG8B. |
| AddLargeInteger UP | Actualización ADD/ADC bajo CLI y retorno del valor anterior. Salva flags después de reservar pila con SUB, no todas las flags originales de entrada. |
| Exfi386 Inc/Dec | RMW de una instrucción en UP, sin prefijo LOCK. Devuelve máscara SF/ZF 0/0x4000/0x8000; no el contador nuevo. No acredita atomicidad entre CPUs o frente a DMA. |
| Fallback MP | Usa el lock compartido con LOCK BTS; no puede sustituirse por CLI. El modelo acotado halló 210 violaciones entre 252 entrelazados si se traslada la versión UP sin ese protocolo. |
| AddLargeStatistic | Las mitades ADD/ADC de UP y los locks parciales de MP no acreditan una lectura atómica de 64 bits. Hay que distinguir suma final correcta y atomicidad del objeto completo. |
| CAS rápido adaptado | Validación de modo/trap, UP/386, IRQL, rango, misma página, PDE/PTE de usuario escribibles y PFN ordinario; commit con CLI. El mismatch también escribe el valor antiguo. Los rechazos pasan al respaldo existente. |
| PrepareWrite adaptado | Conserva validación de permisos/COW, PFN y hueco VGA, guardas IF, resolución acotada y revalidación antes del commit. No se eliminó ningún control de memoria. |

CLI sólo cubre interrupciones enmascarables locales. No prueba exclusión frente
a NMI, DMA, otros CPUs o escritores ajenos al protocolo. Tampoco convierte un
buffer residente en una asignación con vida útil y ausencia de alias demostradas.
El orden temporal de lecturas, las escrituras de pila, los accesos RMW fallidos,
las excepciones y los eventos del depurador son obligaciones independientes de
la igualdad del valor final.
El contador de SList UP se actualiza como DWORD; la fórmula del contador
empaquetado de la ruta CX8 disponible produce diferencias observables y no se
adoptó como identidad matemática de la versión UP. Tampoco se atribuye a CLI
una barrera de memoria entre CPUs tomada de contratos modernos de Interlocked.
El 386 reconoce interrupciones entre instrucciones; los faults guardan la
instrucción causante y las traps la frontera posterior. Eso ayuda a interpretar
el RMW individual y el reintento de CPU, pero no promete rollback de una función
completa que ya ejecutó otras instrucciones o publicó memoria.
[Interrupciones 386](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_02.htm),
[clasificación de excepciones](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_08.htm).
El [catálogo de accesos y privilegios](native-architectural-access-frontiers.json)
liga 57 sitios de las seis funciones a sus operandos explícitos y de pila.
Compare64 usa EBP para el target, de modo que esos accesos seleccionan SS por
defecto aunque el objeto sea un dato. Cambiar la base por otro registro puede
alterar segmento y excepción fuera del modelo plano. No se identificó registro
local de handler en esos cuerpos; SEH exterior y despacho de NT4 siguen siendo
fronteras de composición, no un rollback de función acreditado.
[Segmentos 386](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s02_03.htm).

Se cerraron relaciones de ejecución normal para **ocho familias**: los seis
respaldos nativos anteriores, MmSizeOfMdl y MmCreateMdl preasignado. Se guardaron
dominios SAT y violaciones UNSAT, decodificadores y consultas SMT. Compare64
necesitó un modelo finito por regiones e inyectividad de direcciones; los dos
UNKNOWN anteriores siguen conservados. Hay **1504 estados de oráculo Unicorn**
(1120 nativos y 384 de creación MDL), que contrastan registros, flags definidas
y memoria normal; no certifican un 386 físico, fallos ni todos los llamadores.

La revisión de MmCreateMdl corrigió una diferencia del modelo de dirección de
retorno: el CALL real apila una VA del kernel, no una RVA normalizada. Se
preservó el modelo inicial como no cualificado para la pila física; la revisión
r2 y el oráculo usan la VA correcta. Ningún candidato fue admitido con el modelo
anterior.

La descripción arquitectónica de LOCK y el bloqueo implícito de XCHG sirven
como marco; el contrato concreto se obtuvo de estos bytes y rutas, no de una
API moderna. [Manual de instrucciones 80386](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm).

## Frecuencia dinámica y medición

CPU efectivo observado: Am386DX, intérprete de 386, 40 MHz, dynarec desactivado.
La verificación lee la configuración efectiva del proceso, no sólo su nombre.
Los contadores registran intentos, finalizaciones sin `abrt`, fases y CPL.
Una finalización sin `abrt` **puede incluir entrega de #UD**; no significa retiro
nativo ni ausencia de excepción. Se vinculó ese detalle al objeto realmente
enlazado del emulador. Un registro histórico separado, con NTDLL del mismo hash,
confirma solicitudes vector6 y retornos al mismo contexto para TryEnter.

El censo de la instalación abarcó 642 módulos PE x86 y 270 exportaciones
relacionadas. Sus 1385 sitios estáticos candidatos no son frecuencias ni una
prueba exhaustiva de alcanzabilidad; NE, DOS y formatos no cubiertos quedaron
clasificados aparte. No se dedicó otra campaña a esos opcodes inactivos.

La cohorte final `selected-route-steady386-r2` terminó normalmente, con journal
íntegro y cierre del observador:

| Observación | Conteo en esa cohorte |
|---|---:|
| SListPop / SListPush nativos | 32626 / 29823 |
| AddLargeInteger / AddLargeStatistic originales | 5892 / 3237 |
| Exfi386 Increment / Decrement originales disponibles | 0 / 0 observado |
| Compare64: entrada/comparaciones/éxito/retorno | 65356 cada uno |
| Compare64 mismatch | 0 observado |
| PrepareWrite: entrada / retorno caliente | 218016 / 218015 |
| Activación tardía v25 | 1 |
| Lecturas de resolución de página del helper | 2 |
| CAS rápido: lectura commit / store éxito / retorno | 953 cada uno |
| CAS rápido → respaldo completo | 1 |
| QSI público normal | 169 |
| NTDLL LOCK INC / DEC final / DEC recursivo | 53491 / 51746 / 1804 |
| NTDLL TryEnter CMPXCHG asistido | 84 intentos |
| NTDLL rama spin CMPXCHG | 0 observado |

Las 1123 entradas de QSI se desglosan en 953 commits rápidos, un respaldo y 169
consultas públicas. No se usa conservación agregada como prueba por llamada o
de atomicidad global. La ausencia de mismatch o de rama spin es de esta muestra;
no declara esas rutas inalcanzables para todo NT4.

El [ledger de frecuencia](active-frequency-ledger.json) conserva los 162 PCs
instrumentados por fase/CPL, con [CSV](active-frequency-ledger.csv). En reposo
se observaron 270 Pop, 274 Push y 26 Compare64, frente a cero AddLarge. Esas son
entradas de cada PC; no se suman entradas, cuerpos y retornos de la misma función.

El detector tuvo 10339 estados fríos y 14559 positivos en la fase sin etiqueta
de arranque/actividad (58.47 % positivos), frente a sólo 59 positivos durante
120.006 s de reposo del arnés. Las fases incluyen trabajo de fondo del sistema;
no se atribuye todo al proceso de prueba. Evidencia completa:
[análisis de rutas](selected-route-steady386-r2-predicate-analysis.json) y
[modelo de impacto en reposo](steady-idle-impact-bound.json).
Para AddLarge, 5892 entradas multiplicadas por su ahorro aislado equivalen a
unos 0.589 ms a 40 MHz en toda esta cohorte, y cero en el intervalo de reposo.
Son [modelos condicionados de componente](frequency-weighted-component-models.json),
sin garantía de ser una cota superior del ahorro en kernel. Esto orienta la
prioridad hacia contratos y coste de ayudas activas completas, antes de una
reescritura amplia o de instrucciones que no se observaron.

La primera cohorte cubrió arranque, ocho procesos hijos, heap, memoria virtual,
archivo con flush/lectura/hash y mappings compartidos. La segunda cerró ocho
historias concurrentes de 16 operaciones, con retornos y estado final
linealizables respecto al orden por hilo y fin-antes-de-inicio. Estas pruebas
aportan cobertura concreta; no son un certificado de estabilidad de todo el OS.

Los 192 controles A/A de CAS completo dieron unos 1046.17 ciclos por llamada
en N4096, pero fallaron el umbral de precisión de un ciclo: p95 absoluto
8.5774/41.4137/14.8887 para N64/1024/4096. Se mantuvieron extremos y negativos.
No se repitió la campaña para buscar una aprobación; se aisló el componente y
se cambió el instrumento de medida.

## Oportunidades y decisiones

La ROM de componentes, sin Windows ni discos, completó 1152 muestras con PIT,
órdenes A/B alternados y controles A/A y B/B. Se contrastó su reloj contra las
fronteras temporales del observador.

| Variante de componente | Resultado | Decisión |
|---|---|---|
| Reusar sólo cache positivo1 del detector | 60.0007 ciclos menos; p95 A/A-B/B 0.0041 ciclos, N4096. Cache frío penaliza 33.9985 ciclos. | Equivalencia normal cerrada para todos los valores del byte de cache. Faltan composición de productores/vida útil/alias y consumidores de depuración. |
| Quitar segunda carga del argumento de AddLarge | 3.9981 ciclos y 3 bytes; p95 de control 0. | Registro ya vivo y equivalencia normal completa. Watchpoint del argumento cambia de dos eventos a uno. |
| Eliminar restore/save en prefijo escalar | Sin variante emitida. | El prefijo ya se evita en RAM; objetivo descartado. |
| Disponer Compare64 para fallos frecuentes | Sin variante emitida. | Cero mismatch observado y modelo de coste desfavorable; no justificado. |
| Quitar máscara PFN antes de umbrales alineados | Identidad de clasificación demostrada. | Flags de rechazo pueden cambiar. Otra máscara parecida controla fin de página y debe conservarse. No se emitió parche. |

La cache propuesta añade un acceso que produce un watchpoint donde el detector
original no lo tenía: 0→1 eventos. La recarga eliminada cambia 2→1. Por tanto,
la equivalencia normal no basta para una sustitución incondicional con traza de
depuración idéntica. Performance-R53 permite únicamente diferencias temporales
documentadas y continuidad probada para consumidores/versiones concretos; estos
negativos no prueban imposible todo dominio R53 más acotado, pero tampoco lo
autorizan automáticamente.
Los 309 rangos de parche y los dos bloques de estado declarados por el
inicializador v25 no se solapan con el byte de cache. Es un cierre sobre esos
metadatos conocidos, no una demostración de todos los escritores por puntero,
aliases o épocas de vida útil del kernel.
[Disjunción de escritores declarados](cpu-cache/declared-v25-writer-disjointness.json).

LEA y reducciones de pila no se introdujeron por patrón sintáctico. Sustituir
SUB/ADD por LEA puede cambiar flags que aquí llegan al retorno; eliminar PUSH/POP
cambia memoria residual, fallos o depuración. El resultado útil del análisis de
vivacidad fue la recarga redundante, con su beneficio y su impedimento exactos.
La sustitución concreta SUB ESP,8→LEA ESP,[ESP-8] en AddLarge conserva los GPR y
el retorno, pero produjo contraejemplos SAT tanto de flags devueltas como de
memoria residual. No se emitió un binario de esa variante. Evidencia:
[rechazo de LEA](native-contracts/AddLarge-LEA-live-flags-rejection.json).
La copia PUSH[head]/POP[node] de SListPush tampoco mejora con la alternativa
PUSH EAX/MOV/MOV/POP EAX: conserva GPR, flags, cabeza y nodo, pero deja otro
valor residual en pila. Añade dos instrucciones y dos bytes; las tablas del
386 dan 12 frente a 10 ciclos nominales para esa secuencia, sin constituir una
medición nueva ni una prueba de optimalidad global.
[Contrato y contraejemplo](native-contracts/SListPush-stack-copy-alternative-rejection.json),
[PUSH](https://www.scs.stanford.edu/05au-cs240c/lab/i386/PUSH.htm),
[POP](https://www.scs.stanford.edu/05au-cs240c/lab/i386/POP.htm),
[MOV](https://www.scs.stanford.edu/05au-cs240c/lab/i386/MOV.htm).
En PrepareWrite se avanzó además sobre la máscara PFN concreta: 33 estados del
CFG muestran que EAX sólo llega a tres comparaciones antes de ser sobrescrito.
La igualdad de cada decisión unsigned se demostró para todo PTE de 32 bits.
Sin embargo, las flags aritméticas todavía alcanzan la llamada de excepción
del rechazo. La vivacidad reduce la obligación pendiente, sin cerrar el contrato
completo ni autorizar quitar la máscara.
[Análisis de vivacidad PFN](memory-range/PrepareWrite-PFN-liveness.json).

## Memoria y MDL de NT4

Se vinculó el CFG residente de PrepareWrite y del CAS completo. No contienen
llamadas directas de creación/liberación MDL; el bloque temporal de 128 bytes
del helper es información sintética de trap, no un MDL. Las obligaciones de
MmAccessFault y de MM/PFN siguen siendo transitivas.

El código específico de NT4 impone un máximo de 16376 páginas en IoAllocateMdl,
con lookaside de hasta 23 páginas. IoFreeMdl puede desmapear y devolver memoria,
pero no llama directamente a MmUnlockPages ni libera automáticamente toda una
cadena. MmProbeAndLockPages tiene una limpieza parcial identificada que llama
a Unlock antes de propagar estado; no se recuperaron exhaustivamente todos sus
bordes SEH. Los conteos 679 alloc/free y 416 lock/unlock no prueban propiedad
por objeto, generaciones ni ausencia de fuga para todos los caminos.

MmSizeOfMdl normal quedó cerrado para todo ULONG. Longitud cero produce el
DWORD 0x40001c/0x400020 según alineación; sólo su reducción a SizeWORD da 28/32.
La fórmula ingenua de páginas falla como igualdad DWORD en ese caso. La creación
preasignada conserva ocho bytes de cabecera que no inicializa; un memset de toda
la estructura sería una transformación distinta. Capacidad real del buffer PFN,
residencia, pins, alias y vida útil no se deducen de la fórmula de tamaño.

La documentación posterior confirma que máximos y obligaciones dependen de
la versión; se usa como contraste, sin importar ABI o layout:
[IoAllocateMdl](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatemdl),
[IoFreeMdl](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreemdl).

## Excepciones, interrupciones de investigación y continuidad

La cohorte inicial se detuvo por una expectativa incorrecta del arnés sobre
WaitAll; las fases anteriores quedaron conservadas y sólo se ejecutaron las
obligaciones pendientes. Para WaitAll, el intervalo de éxito no exige únicamente
WAIT_OBJECT_0. [Contrato documentado de WaitForMultipleObjects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects).

La cohorte de reposo de diez minutos quedó censurada por el watchdog heredado
de cuatro minutos. Se conservaron RAM, trazas, conteos parciales y delta; no se
atribuyó el cierre a un bugcheck o a Interlocked. La revisión de 120 segundos
mantiene ese watchdog, añadió journal parcial y marcadores del intervalo, y
terminó normalmente. Los cierres censurados no se agregan como intervalos
completos ni como medidas de frecuencia por segundo.

La ROM adicional de fallos nativos usa copias exactas de los respaldos y buffers
propios con una página ausente, fuera del contrato API de memoria residente.
Su coordinador cerró a las 07:05:08 UTC sin iniciar un emulador, porque el recurso
seguía ocupado. Estado: `NOT_STARTED_RESOURCE_WINDOW_CLOSED` en
`native-fault-frontiers386-r1-resource-wait.json`. La ROM preparada no acredita
recuperación ni preservación de excepciones; esa comprobación sigue pendiente.

## Aplicación metodológica a Windows 2000 y XP386

Son transferibles el procedimiento de comparar fuente/disco/RAM, identificar
selectors tardíos y medir ramas activas; la separación UP/MP; las pruebas de
dominio no vacío; el contraste de contexto completo y pila; el análisis de
residencia/propiedad por generación; y el registro de fallos y eventos de
depuración antes de admitir transformaciones.

Cada Windows necesita sus propias fuentes, símbolos, bytes, selección efectiva,
contratos y medición. No se transfirieron binarios, offsets, estructuras ni
certificados. Se dejó una cápsula de métodos delimitados en
`Downloads/retro-lab-shared-r10/NT4-active-fallback-methods-v55-final.md`, con
recibo propio y las revisiones anteriores conservadas.

## Estado de admisión y continuación

No se integró ningún candidato nuevo ni se promovió ISO. Las pruebas de
componentes y las relaciones normales permanecen separadas de atomicidad,
excepciones, depuración, vida útil y estabilidad de sistema. Strict y DDRAW
mantienen sus contratos y pendientes anteriores; no se probó Street Chaves.
Las decisiones por variante y sus hashes están en el
[ledger de admisión r2](admission-ledger-r2.json).

Último delta válido de WORK: **selected-route-steady386-r2**, 873128 bytes,
reconstrucción completa SHA-256 y CRC ZIP verificadas. No restaurar usando el
preparador antiguo que espera el estado v54. Los siguientes pasos concretos
figuran en [NEXT-ACTIONS.md](NEXT-ACTIONS.md), con prioridad en cerrar los
consumidores y garantías de rutas activas antes de ampliar el catálogo estático.

El recibo final registra integridad de módulos/ISO, presupuesto real, estado de
coordinadores y resultados finales de la ROM. Conserva los negativos, UNKNOWN,
modelos sustituidos y checkpoints; no transforma su existencia en admisión.

## Cierre de la sesión autorizada

2026-12-10T07:23:34.888966+00:00 UTC. Plazo de cinco horas cumplido. La ROM adicional de fallos no se ejecutó: estado NOT_STARTED_RESOURCE_WINDOW_CLOSED. El recurso permaneció ocupado hasta cerrar su ventana. No se detuvo ningún emulador ajeno; la prueba queda pendiente y no aporta una garantía de recuperación.

El ledger final es admission-ledger-r2.json: ocho familias normales y siete decisiones focalizadas; cero nuevas admisiones, integraciones o ISO promovidas. Integridad y almacenamiento finales: closure-integrity-final.json. La sesión termina por su plazo; las obligaciones abiertas permanecen en NEXT-ACTIONS.md.
