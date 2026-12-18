# Interrupciones y continuidad de NT4

## Nueva prioridad autónoma de cinco horas

Sesión iniciada 2026-12-10 02:23:20 UTC, límite 07:23:20 UTC. Se verificó el recibo
v54 del 9 de diciembre y el último delta sin restaurar ni repetir ensayos. No se
encontró un 86Box/QEMU activo ni locks NT4 al comenzar. DDRAW queda preservado y
secundario por instrucción del usuario. No se interrumpieron experimentos ajenos.
La recuperación vigente y su presupuesto constan en `performance-v55/resume-verification.json`.

Se preservaron UNKNOWN del solver en AddLargeInteger (teoría mixta inicial,
resuelto después con aritmética de bit-vectors) y CompareExchange64 (dos métodos
todavía pendientes). El oráculo SListPush detectó una suposición errónea de EAX y
una escritura temporal de pila omitida; SAT, fallo y corrección permanecen.
No son fallos de una optimización instalada. Una consulta psutil sobre el PID del
auditor no estuvo disponible; no se tomó como prueba de ausencia y no se detuvo
ni reinició el proceso ni se retiró su lock. Las fuentes originales ausentes de
sus rutas antiguas se recuperaron por hashes desde extents retenidos de la ISO,
sin repetir una limpieza/traslado ni restaurar medios completos.

## Reanudación del 2026-12-09

La primera lectura de la petición adjunta fue interrumpida explícitamente por
el usuario. No se había iniciado un experimento ni modificado una imagen.
Se releyó el archivo y se verificó el estado real: sin VM/lock propios activos.
Se comprobaron el recibo R53 y el último checkpoint; los discos coinciden y no
fue necesario restaurarlos. No se reintentó ninguna operación restringida.
La nueva ejecución diagnóstica está bajo el lock compartido y registra sólo
contadores agregados y fotogramas de prueba, conforme a CURRENT-STATE.md.

## Cierre verificable de la continuación 2026-12-09

Se recuperó el resultado de la cohorte 1B14A después de la compactación del
contexto del chat, sin reiniciar su proceso ni repetir el ensayo. Después se
midió 1B17C de forma independiente. Ambas cohortes terminaron correctamente pero
fallaron la precisión A/A. No hubo reintentos por una restricción de seguridad.
Una consulta de inventario CIM devolvió recurso no disponible y no se repitió;
el cierre se comprobó con consultas de sólo lectura a los PID propios conocidos.
No se alteraron protecciones de buffers del proveedor. Último checkpoint válido:
`performance-v54/api-second-site386-r1-compact-checkpoint.json`, reconstrucción
SHA-256 completa y CRC verificados. No queda una VM propia activa. La admisión
de sistema sigue pendiente; ver el informe del 2026-12-09 y CURRENT-STATE.md.

## Historial observado

Checkpoint de esta continuación al 2026-12-09: las cuatro cohortes nuevas han
terminado. El último delta es `performance-v54/api-second-site386-r1-compact-checkpoint.json`:
869791 bytes comprimidos, reconstrucción completa SHA-256 y CRC verificados.
No se detecta un proceso para ninguno de los cuatro PID de emuladores propios;
los locks están liberados. Ambos pilotos individuales de API fallaron precisión.
La verificación final de referencias heredadas continúa sin reiniciar ensayos.

- Los chats anteriores de NT4 terminaron con errores que indicaban marcado por
  posible riesgo de ciberseguridad, incluido un error durante compactación remota.
  Se consultó ese historial para informar del estado; no se reprodujeron esas
  operaciones ni se intentó eludir la restricción. El trabajo actual se limita a
  optimización aritmética y pruebas locales de compatibilidad de un sistema propio.
- En esta continuación, el primer intento de `DDRAW-owned-debug386-r1` no creó
  un escritorio privado: error de acceso de Windows 5 dentro del sandbox.
  `reports/run/result.json` preserva `started: false`; no produjo mediciones Windows.
  Se solicitó la escalación específica y la ejecución autorizada quedó registrada
  por separado como `DDRAW-owned-debug386-r2`. No fue una denegación de auto-review.
- Al retomar con la consulta «en cual aprte estabas», se comprobó que no quedaban
  procesos 86Box/Python ni lock propios. El ensayo siguiente estaba compilado,
  todavía sin ejecutar. Se continuó desde los deltas verificados y se ejecutó
  `DDRAW-function-debug386-r1`; no se duplicó una VM activa.

## Checkpoint válido más reciente al iniciar la medición actual

`performance-v53/DDRAW-function-debug386-r1-compact-checkpoint.json` y el delta
que referencia. Reconstrucción completa SHA-256 y CRC ZIP verificados.
Resultados funcionales: `DDRAW-function-debug386-r1-analysis.json`.
Prueba nueva: `DDRAW-extra-1B14A-proof.json` y consulta SMT referenciada.

## Reanudación

Leer CURRENT-STATE.md y el resultado más reciente. Comprobar el lock y su proceso
antes de iniciar trabajo. No reiniciar ni detener ensayos de otros chats. No
repetir pruebas aceptadas sin una obligación nueva identificada. Una ejecución
inconclusa conserva su estado y no cuenta como éxito ni se reanuda a ciegas.

## Coordinación del 2026-12-08

Se encontraron aportes del otro chat «Revisar parche de Windows NT 4.0» sobre esta
misma carpeta: analizador temporal, documentación, límite actualizado a 15 GB y
un ensayo de concurrencia preparado. Su historial confirma la autorización del
usuario para los 15 GB y un posterior error de sistema en ese chat. Se revisaron
los procesos y el lock; no se duplicó la VM ni se detuvo otro proceso.

Se conservó ese trabajo. Se corrigió únicamente el índice de dirección del evento
kind-20 del analizador y se publicaron sus resultados bajo un nombre temporal
separado para respetar el análisis funcional ya publicado e inmutable. Los errores
del analizador no se contaron como fallos del candidato ni provocaron repetir las
ejecuciones. Los journals originales permiten auditar la corrección.

Los últimos checkpoints nuevos verificados son los de `DDRAW-function-timing386-r1`,
`DDRAW-function-timing386-r2` y `DDRAW-concurrency386-r1`. La campaña temporal piloto
falló sus criterios y se conserva íntegra. La nueva campaña de precisión es una
investigación independiente, predeclarada antes de medir, que no cambia los
contratos de compatibilidad ni borra resultados desfavorables.

## Último estado cerrado

La campaña de precisión terminó en dos arranques y pasó su criterio principal
en ambos. Los cuatro journals temporales, incluido el piloto que falló, se
conservan. El último estado de discos está en
`DDRAW-function-precision386-r2-compact-checkpoint.json`, con reconstrucción
SHA-256 completa y CRC verificados (delta de 865126 bytes). No queda una VM propia
activa. La comprobación final de referencias heredadas y el recibo de evidencia
de esta continuación no equivalen a una admisión o instalación de sistema.

## 2026-12-10 03:44 UTC: emulador ocupado

La auditoría offline terminó normalmente y liberó su lock. El preflight host del control ROM detectó otro 86Box PID 3664; abortó antes de preparar o iniciar VM. No es rechazo de aprobación. No se detuvo ni duplicó ese proceso. Continúa trabajo offline; último delta de discos válido: v54 api-second-site386-r1. Se releyeron AGENTS global, Descargas y proyecto sin cambiar contratos ni plazo.


## 2026-12-10: falso negativo del arnés WaitAll

La primera cohorte v55 guardó 26 filas, seis fases OS completas, frecuencias agregadas y ocho escrituras originales de selección CPU. Su arnés confundió WaitAll=3 con fallo; ese valor pertenece al rango documentado de éxito. Se preservan journal, análisis parcial y delta r1 de 877540 bytes, con reconstrucción completa verificada. R2 corrige únicamente el diagnóstico y añade joins individuales/QPC; ejecuta sólo concurrencia y A/A pendientes. No cambia el sistema ni repite las seis fases ya comprobadas. No es interrupción por seguridad ni evidencia de un fallo de Interlocked.


## 2026-12-10: cohorte larga censurada y recuperación acotada

El diagnóstico de600000ms superó el watchdog240000ms del padre heredado, cuyo DLL coincide con la fuente conservada. El hijo desapareció sin finalización; el runner preservó captura y contadores y no encontró journal completo. Cierre negativo explícito y delta872727 bytes verificados antes de reutilizar discos. No se quitó ni amplió el watchdog. Nuevo método120000ms con persistencia parcial; un único recurso-waiter r2 espera sin mutar procesos ajenos ni repetir automáticamente operaciones restringidas. El plazo original07:23:20UTC permanece.


## v55: recuperación del reposo y disponibilidad final

La revisión120s terminó correctamente sin ampliar watchdog. Se cerró el coordinador72481 y el delta873128bytes. La ROM adicional de fallos no pudo iniciar en su primer preflight por86Box ajenoPID18476; no es rechazo de aprobación. Un único waiter de sesión espera hasta07:05UTC y no muta procesos ajenos. Último checkpoint de discos: selected-route-steady386-r2.

## Cierre v55

La ROM adicional de fallos no se ejecutó: estado NOT_STARTED_RESOURCE_WINDOW_CLOSED. El recurso permaneció ocupado hasta cerrar su ventana. No se detuvo ningún emulador ajeno; la prueba queda pendiente y no aporta una garantía de recuperación. Último delta válido: selected-route-steady386-r2. Sesión finalizada por plazo, sin automatización ni trabajos posteriores programados.

## v56: continuidad de ejecución y diagnósticos

Reanudación parent1006hashes/656CAS/deltaCRCverificados. Emulador ajenoPID24008 ocupa recurso: un único waiter64786 espera sin tocarlo. SolverRtlLeave primera formulación no concedióaceptación y eldriver no persistiórespuesta: se conservaINCONCLUSIVE sin reejecutar, sustituidométodode regiones. OráculoRtlEnter inicial falló enRET porstack16implícito del fixtureGDTR; r2SSplano32corrigióel banco, noNTDLL. Ver recibosNTDLL.


## v56: incidencias de oráculos y cierre PrepareWrite
La ROM de fallos conservó cuatro diferencias de palabra alta causadas por inicialización secuencial del banco: el oráculo r2 propaga exclusivamente sus estados esperados previos y pasa10casos sin repetirCPU. La primera captura artificial cruda falló con fixture reutilizado; diagnóstico y r2 con una instancia nueva por caso conservados,5casos aprobados. PrepareWrite tuvo UNKNOWN de inyectividad monolítica, TEST inicialmente no soportado, error de cardinalidad de caminos y un error de indentación previo a ejecutar. Se conserva un replay accidental de15consultas aceptadas del driver antiguo; no se repitieron pruebasCPU/Windows y las continuaciones reutilizan pruebas por hash/AST. No son rechazos de aprobación automática ni autorizan eludir restricciones. Último hito válido: contrato rápido r5 y oráculo256casos.


## v56: composición escalar y contraejemplo del dominio de pila
Un adaptador de pila intentó usar Store de arrays sobre regiones al construirCALL y falló antes de aplicar el lema; corregido sin pruebasCPU. El dominio amplio de pila no implicaba los límites conservadores del lema del auxiliar; SAT registrado en InterlockedCompareExchange-actual-helper-precondition.json. La composiciónr2 declara explícitamente su rangoESP reducido y no certifica los extremos excluidos. Pruebas aceptadas previas reutilizadas por hash/AST. Checkpoint válido: cinco composiciones y1280casos nuevos con auxiliar real. Coordinador86403 permanece único y no modifica emuladores ajenos.


## v56: corrección del dominio real del marco #UD y muestreo de alias
Compare64 alias: la primera prueba se detuvo en su primer caso porque la listaPC tenía3E3FCh en vezde3E3FBh. GPR/FLAGS/memoria ya coincidían; se derivan los cuatroPC de bytes reales,512casos aprobados. Try: un generador no encontró una plantilla con puntoycoma inexistente y falló antes de ejecutar. El primer dominio separabaESP/EBP y no incluía la entrada real#UD. No se presenta como certificado de ésta; se conservan sus2teoremas y256casos. La revisiónr2 une marco/scratch y fijaESP=EBP según prólogo residente, con nuevos teoremas y256casos. Último checkpoint válido incorpora ambos ámbitos y la limitación explícita antes de3F844/IRET. No procesosVM alterados por estas correcciones.


## v56: negativo de pintura y continuidad independiente
El perfil Windows completó su journal con1error:Paints0/Timer15, mientras16casosdeCS,4hilosy80capturasAPI pasan. Se conserva fallo global, delta completo y referenciasintactas; no replay de los subbancos aceptados. El planTryr1 requería éxito global y queda sin ejecutar. Nuevo planr2, predeclarado antesdelanzar, estudiaTry de formaindependiente según instrucción de separar líneas legítimas; no cambia el resultado anterior ni las puertas de integración. El comprobador de integridad encontró path numérico en metadatos deeventos y falló antesdelrecibo; se corrigió el filtrodetipo y completó sólolectura, sin repetir pruebasfuncionales. Descriptores/segmentosdelretorno común están fuera del modeloimplícito; sidecarsegment-memory-scope declara límites y el banco comparaGDT yaaccedida. Nuevo coordinador único20029 espera86Box14480 tras terminar86403; no interrupción ni duplicación deVM.


## v56: generadores LEA y diagnóstico gráfico preparados
LEA: primera preparación falló antesdeconsultar porimportz3faltante; corregido. En el generadorPIT se detectó antesdeconstruir que reemplazar range4global afectaba el buclepart; se limitó al buclecase,384filasverificadas. Paint r1compiló objeto, pero el filtro sinCRT rechazó_memset deZeroMemory. Fuente yobjeto/logconservados; r2fuente/labseparados usaBSS. NoAPI niCPUdeese banco ejecutada aún. NiPIT deLEA ni diagnóstico gráfico están coordinados o enejecución; sóloTry20029espera elrecurso. No se repiten campañasaceptadas por estos errores.


## v56: cierre de rechazo PFN y sucesión de coordinadores
La cardinalidad de rechazos es1camino con2clasesPFN, no2caminos. Se corrigió el banco antes de los teoremas de rechazo; pruebas de inyectividad reutilizadas. Path+str en el primer calificadorde rechazo falló antes de ejecutar casos; corregido y256pares nuevos pasan. Try20029terminó y se recogió; nuevo66126es único,espera14060ajeno. PlanPIT384supersedido sin ejecutar por768de2hipótesis; ningúnbancoaceptadorepetido. Paint r3inicializaRECTpara que unAPI fallidono provoquelecturasde coordenadasnoinicializadas. R2no se ejecutó; fuente/lab/plan nuevos conservados. LosfragmentosPFN/LEA noestáncargados enWindows, los negativosanteriores y el falloglobaldepintura siguen vigentes.


## v56: recuperación de contexto y continuidad sin duplicación
Trascompactación se releenestado/cola/instruccionesy se comprueba66126único. NEXT-ACTIONS retenía20029 ytotalesantiguos; corregido sin repetirexperimentos. Unaplicadordeparche rechazóDelete/Adddelmismopathantesdemutar; se escribiódespuéselarchivoautorizado. No rechazodeaprobación ni operaciónrestringida repetida. NuevoPIT768cerrado, CASprivadode referencia enejecución, últimocheckpointválidoexplicit-traces-public-fallback-and-NMI-negative hastaelsiguientesellado.


## v56: corrección semántica NMI y diagnóstico gráfico no ejecutado
RevisarIDT2descubrepuertadetareatipo5, nointerruptgate. ElmodeloabstractodesavedFLAGSsobrepilaquevuelve no correspondealvector2NT4seleccionado; sepreservanlosnegativosysedeclaraesta noinstanciación. Nuevabindingoriginal/disco/RAMyHALCFG; noentregaCPUdeNMI. PaintR3noinicióantes16:00:35porrecursoajeno; coordinador66126cerrado16:00:36ysalidarecogida. Noreintentarautomáticamenteniampliarventana. Checkpointválidoanterior direct-CAS-window-frequency-and-reference-pass; siguienteincluyecorrecciónNMI.


## v56: diferencia de saltos de línea durante el cierre
Elverificadorpadre esperabaCURRENT-STATEcomoprefijobyteidéntico yparóantesdelock/discos. append_once decheckpoint_preparewriteleyó/escribiótexto ynormalizó22LFsueltosaCRLF. Se verificóqueltextopadrecompletoeselprefijoactualtrasnormalizarsólofindelínea; bytesoriginalesexactosSHA b773ec... conservadosenCAS yparent-CURRENT-STATE-receipt-exact.md. Se documentalaexcepciónsólo delarchivo decontinuidad; binarios/pruebas/mediciones mantienenhashestrictos. No contenido perdido, nomutaciónWORK,noreplayfuncional.


## v56: finalización por plazo y conservación de pendientes
La ventana termina a16:40:35UTC. Coordinadores propios cerrados; pinturaR3 permaneceNOT_STARTED_RESOURCE_WINDOW_CLOSED. Se conservaron negativos,UNKNOWN,correccionesNMI y copias exactas de continuidad. Sin nuevas tareas programadas ni procesos ajenos modificados; cierre por plazo, no por cumplimiento integral del proyecto.


## v57: escritorio privado denegado antes de arrancar
Intentor1CreateDesktopAccessDenied5antesdeiniciar86Box;nodatosCPU/NT4. Preparaciónselladadelta793629B,coordinadorterminalrecogido. Continuaciónr2mismpayloadr3nuncaejecutadocon solicitudexplícitadeescalaciónparasuescritorioprivado. No usar escritoriointeractivoni eludircontroles;si revisiónrechaza,conservarbloqueoycontinuaroffline.


## v57: metadatos heredados del plan de control de arranque
Elplandeejecuciónstartupcopiócamposinformativosr3(phases25/26 yunchangedpayload) aunqueelprotocolo científico propio ya predeclaraba30/31yC/EXEnuevos. Se conservóv1yse publicódocumentor2considecar;lab,journal,hashes,targets,plazoyumbralesidénticos. Noplanenmarcha sobrescrito,noreinicio,nilímitesretrospectivoscambiados.


## v57 full alias symbolic timeout 1810UTC
Consulta monolítica de factibilidad FA133 agotó10s y produjoUNKNOWN;SMT y motivo preservados. No es falloCPU ni contraejemplo. Continúa por correspondencia estructural del prefijo común y lema general del tramo cambiado, sin repetir consulta ni aumentar límites. Checkpoint de pintura falló inicialmente al intentar publicar NEXT existente; no reescritura ocurrió; se corrigió con append_bytes y se conservó el checkpoint de132artefactos.


## v57 general alias proof publication recovery
Los25pares del lema general terminaron5PROVED_NONVACUOUS/20UNSAT antes de una aserción de publicación: ruta heredada del testigo apuntaba al directorio anterior. No se sobrescribió evidencia. El intento de reanudación detectó distinta serialización SMT antes de ejecutar solver; no repitió teoremas aceptados. Se agregaron los25resultados persistidos con verificación SHA y se comprobó el CFG del prefijo por separado. UNKNOWN monolítico intacto; nuevo resultado compuesto limitado a accesos RAM exitosos.


## v57 fixture hook recovery 1818UTC
Smoke de fixture paginado se detuvo en su hook al usar mem_read físico conPC virtual801FA080; no fallo del servicio. r1negativo conservado. Hook r2traduce rangos conocidos del fixture;64llamadas completas/4filas pasan, sin afirmación temporalPIT ni certificado386. Payload de calificación no cambió.


## v57 MDL controlled-pause recovery
El banco original de handoff superó216casos/negativo cabezaNULL/negativo frescura antes de fallar su pausa por end-address en una traducción cacheada. Fuente/hash y barreras previas conservados; no se repitieron216casos. Continuación usa hook de PC explícito sólo para nuevo interleaving: dos anexadores retornan, últimoenlace sobrescribe descriptorB. Es obligación de serialización del llamador, no certificado de schedulerNT4 ni nuevaoptimización.


## v57 MDL pause scope clarification
Precisión: no está demostrada la causa interna de la pausaend-address fallida; caché de traducción es hipótesis. Lo observado es ausencia delPC esperado y continuación correcta porhook. Los216casos previos se conservan por hash de fuente/barrerasassert anteriores; el fallo ocurrió antes del volcado de cada fila. No se declara un archivo de216mediciones crudas inexistente.


## v57 native RAM audit schema corrections
AuditoríaRO deRAMnativa asumióram_sha256 ystopped_snapshotTrue por esquema delrunnerWindows. ElrunnerROM noincluyeesehash y reportaFalse; se corrigió antes de publicarresultado. Hashesprimeralectura registrados, captura no declarada atómica/pausada.128B/36B/540B nativos pasan. Noexperimento repetido.


## v57 zero20 DB build correction
Builder deROMDB rechazó REP MOVSD ambiguo paraKeystone; se sustituyó la copia de evidencia por128REP MOVSB antes de publicarROM/ejecutarCPU. Diagnóstico posterior4casos pasa. No se repitieron campañas aceptadas ni se cambió kernel/ISO.


## v57 20:27UTC: prefix TF bank compile-only recovery
Before any guest execution, undefined-symbol check rejected three nonvolatile arrays visible only through inline asm. Original source/object/log preserved in prefix-TF-build-failure-r1 and prefix-TF-NT4-lab-r1. Marked compiler-visible arrays volatile and prepared a fresh r2 build. No accepted campaign repeated; sole queued NT4 profile unaffected.


## v57 exploratory labels corrected 2026-12-10T21:22:29.452124+00:00
Fresh RAM exploratory read used two swapped private-entry names and two scalar interior addresses. Original raw bytes/record preserved in context-profile386-r1-fresh-route-read.json. Corrected export-derived binding-r2 validates all five resident scalar JMP targets and clarifies ExInterlockedAddLargeInteger export directly names3E428; privateMP3E45C redirects there. No mathematical proof, CPU experiment, timing or integration used the mistaken labels. Conditional TF rearm concern remains predicted only until current bank executes; current coordinator and artifacts untouched.


## v57 console-only encoding after complete lookaside interleaving 2026-12-10T21:31:08.475261+00:00
Original IoFreeMdl interleaving/control and max-depth counterexample completed all checks and persisted JSON before final Unicode arrow print failed under cp1252. Verified source hash and result receipts without replay. No experiment, query or VM rerun; original output failure retained. This is not a functional/kernel failure.


## v57 confirmed NT4 TF-filter recovery 2026-12-10T22:50:21.451838+00:00
TF r1 completed with8normal controls passing and8debug cases reporting a single event at entryPC0. Original NT4 #DB entry clears savedTF; pending filter failed to rearm. Failure/analysis/delta preserved and session8422 collected. Corrected only future debug filter: rearmTF after every nonterminal event, log arrivedTF0 separately from resumedTF1. Buildr3/cohortr2 repeats only8unaccepteddebug cases, reuses8acceptednormal controls by hash. No kernel/candidate change, no gate waiver.


## v57 revisión preventiva de coordinador futuro 2026-12-10T23:53:43.168658+00:00
No hubo interrupción de VM: corrección offline previa al primer lanzamiento del PFN, sólo directorios de dos logs. No se repitieron pruebas aceptadas ni se tocaron procesos ajenos. Fuente y binding preservados. Último checkpoint válido anterior: measured-priority-and-savedESP-domain-counterexamples.


## v57 validaciones offline de frecuencia 2026-12-11T00:15:48.109382+00:00
Se conservaron GUI-frequency-target-order-diagnostic.json y GUI-frequency-hook-mismatch-diagnostic.json con fuentes previas. Ambos fueron asserts antes de emitir resultados, no fallos del guest ni restricciones de seguridad. Análisis corregido lee PC,length,id,bytes y conserva un mismatch de activación sin atribución no observada. No se repitió el GUI aceptado. Checkpoint anterior AddLarge-qualification-pass-data-observations-fault-frontiers válido.


## v57 recuperación de estado PFN y consola ENTER 2026-12-11T00:37:38.232836+00:00
PFN:WinError5os.replace delstatuspropio despuésde4qualaceptadosyantesmedición;originalcerrado,estadotmpresguardado. recover_PFN_measurement_v57.py ejecutósólo768muestraspendientes yterminóCOMPLETED. Lectorescentralesincluyennombresversionadosresource-wait*.json; ningúncoordinadorencursomodificado. ENTERpreparadorimprimióflechaUnicodecp1252despuésdepersistirtodosartefactos;fuente/error/supplementguardados, impresióndejadaASCII,sinrepetirpreparación/CPU. Últimocheckpointanterior complete-native-three-captures-GUI-frequency-and-future-probe válido.


## v57 análisis de llamadores del perfil nuevo 2026-12-11T00:52:05.812036+00:00
La metadata de loaded_kernel_modules sólo contenía módulo/base; un análisis offline supuso SizeOfImage y falló antes de emitir. Fuente/diagnóstico preservados; se obtuvo SizeOfImage del encabezado PE32 residente y el binding pasó. No hubo VM, consulta aceptada ni workload repetido por ese fallo. El perfil nuevo sí repite la carga de referencia con justificación técnica: medir propiedades por hit y TR que el observador anterior no registraba, después de calificar el observador nuevo.


## v57 verificaciones finales corregidas 2026-12-11T01:08:58.764959+00:00
Dos fallos del verificador de sólo lectura se conservaron con sus fuentes: keyword unchanged duplicada y un assert que esperaba AGENTS v56 como prefijo del AGENTS activo v57. La cadena correcta verifica las copias padre exactas, los prefijos de CURRENT/INTERRUPTIONS y el prefijo activo AGENTS desde el primer CAS v57. No se reescribió documentación para hacer pasar el check, no se restauró WORK y no hubo replay CPU/PIT/OS/SMT. El pase completo corregido verificó3discos,4módulos,6referencias/fuentes y2842artefactospadre.


## v57 fin de la sesión de ocho horas 2026-12-11
Cierre planificado por finalización de las ocho horas, no interrupción de experimento. Todos los experimentos iniciados terminaron, incluidos perfil de dominio y recuperación de medición PFN. Fallos ordinarios y limitaciones de observadores están conservados. No se cancelaron procesos ni se repitieron operaciones restringidas.
