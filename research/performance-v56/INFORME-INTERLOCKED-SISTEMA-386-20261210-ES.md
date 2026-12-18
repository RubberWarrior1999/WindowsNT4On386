# NT4 Performance v56: auditoría de las rutas seleccionadas sobre el 386

**Sesión cerrada por agotamiento de la ventana autorizada.** Ventana autorizada:
10 de diciembre de2026,11:40:35–16:40:35UTC,07:40:35–12:40:35Caracas. Últimos 20 minutos reservados
para cierre. Los trabajos propios terminaron; no se iniciarán nuevos experimentos.

## Resultado y criterio de admisión

No hay optimizaciones nuevas admitidas o integradas, ni ISO nueva. Bytes realmente
recuperados:0; mejora integrada de Windows medida:ninguna. Los resultados positivos
de componentes no cierran automáticamente sus contratos arquitectónicos.
Performance-R53, Strict, ISOv25 y referencias protegidas conservan sus condiciones.
Una continuidad versionada necesita demostrar sus consumidores; no se declara que
toda diferencia intermedia sea imposible de acomodar en cualquier dominio acotado.

Se reutilizaron ocho familias normales y 1504 casos del cierre v55. V56 añade 12136
entradas lógicas offline, con ámbitos diferentes: fragmentos, componentes, guardas,
trabajadores y funciones en dominios normales. No son12136certificados del sistema.
Cinco fixtures artificiales y dos pares adversariales se cuentan por separado.
Inventario con hashes y decisiones: [admission-ledger-final.json](admission-ledger-final.json).

## Originales, adaptaciones y selección efectiva

El análisis distingue fuente histórica, imagen instalada, escrituras de arranque,
bytes residentes y ejecución observada. Los cuerpos históricos se vinculan por
hash/extensión recuperada; esto no añade una nueva certificación del proveedor.

| Familia | Origen y selección | Garantía o límite relevante |
|---|---|---|
| SListPop | Original NT4 UP;3E320→3E368; cuerpo completo17B | IF se guarda/restaura; la exclusión no demuestra propiedad ni generación del nodo |
| SListPush | Original NT4 UP;3E344→3E37C;15B | Preserva las garantías originales de cabeza/nodo; no sustituir por un protocolo MP |
| CompareExchange64 | Original NT4 UP;3E3D0→3E3EC;50B | Snapshots de entradas antesCLI; actualización bajoIF0; alias exactos adicionales auditados |
| AddLargeInteger | Original NT4 UP;3E45C→3E428;49B | Retorno anterior y suma64; lectura redundante observable, candidato no admitido |
| AddLargeStatistic | Cuerpo UP seleccionado3E2A0,7B | ADD bajo/ADC alto; FLAGS del ADC alto, ZF no resume todo 64 bits; no snapshot64atómico |
| Exfi386Inc/Dec | Cuerpos nativos disponibles,10B cada uno | Cero entradas observadas en cohortev55; no equivale a inalcanzabilidad global |
| Escalares kernel | Adaptación existente; activación v25 selecciona cuerpo compatible+19 | Se omiten prefijos puenteados y se conserva PrepareWrite realmente residente |
| K32 INC/DEC/ExAdd | Cuerpos con XADD yNOP UP previo, RVA511A/512E/5169 | XADD requiere asistencia en386; guardas/trabajadores añadidos son adaptaciones existentes |
| K32 Exchange/CAS | Puentes privados5C0A0/5C110; CAS víaQSIprivadoFA080 | XCHG nativo separado del CAS; CF atendido del servicio no es CF público de comparación |
| NTDLL sincronización | Enter/Leave/Try y evento diferido originales | LOCKINC/DEC nativos; CMPXCHG de Try/publicación se asiste; no suponer un semáforo moderno |
| HAL UP | Selección/bytes de referencia conservados | No se modifica IRQL ni se toma una implementación UP como prueba MP |

Los cuatro saltos y las ocho escrituras de inicialización son originales de NT4,
no nuevas adaptaciones. La condición original incluye ID/CPUID cuando corresponde;
no se deriva la selección de la mera presencia de una instrucción. Se conserva
`performance-v55/stock-CPU-selection-binding.json` y la evidencia dinámica del padre.
Los límites completos corregidos son los de `native-complete-CFG-extents-r3.json`;
las ventanas antiguas más cortas no redefinen la longitud de las funciones.

La activación posterior restaura PrepareWrite enF2E48 y retargetea las cinco entradas
escalares. Los contratos v56 parten de esos bytes residentes, no del desvío en disco
ni de los prefijos que quedan puenteados. Servicio privado y puenteK32 coinciden
en disco/RAM de dos cohortes. Los tres trabajadores XADD y sus seis entradas de
allowlist también están ligados a dos capturas: tres entradas bare corresponden
al NOP residente; las tres conLOCK siguen disponibles. Esa vinculación estática
no es un contador directo de sus commits.

## Frecuencia: cohortes y fronteras separadas

Referencia v55, sin repetir la cohorte aceptada:

| Frontera | Entradas observadas |
|---|---:|
| PrepareWrite |218016|
| Compare64 |65356|
| NTDLL LOCKINC |53491|
| NTDLL DECfinal |51746|
| SListPop |32626|
| SListPush |29823|
| AddLargeInteger |5892|
| AddLargeStatistic |3237|

No son frecuencias universales ni se suman entradas, cuerpos y retornos como llamadas
distintas. Compare64 mostró65356éxitos y0mismatches en esa cohorte, por lo que no
se vuelve a priorizar una disposición failure-first sin nueva evidencia.

V55 observó 953commitsCASrápidos,1respaldo completo y169consultasQSIpúblicas. El
perfil sincronización v56 observó 872 retornos rápidos,864 escrituras de éxito y8
escrituras del valor anterior por mismatch;169continuacionesQSIpúblicas. No se
deduce de esos commits cuántas veces se ejecutó cada máscara/guarda: reintentos y
salidas intermedias son fronteras distintas. El nuevo perfilCAS pasa 1024 llamadas
privadas:512coincidencias en fase27 y512mismatches en fase28. En cada fase se
observan512máscaras/512restas/512 comparaciones altas/512 commits/512 retornos, con
cero fallos o mismatches de bytes; las comparaciones bajas dan0hits. No se suman
esas fronteras como llamadas distintas. Concuerda con el camino alto válidoPFN
[100000h,2000000h), sin capturar un PTE porhit ni generalizar la distribución.
LEA del contexto tiene201365hits en fase0 de arranque/fondo y0enlas fases27/28; su
frecuencia no convierte el resultadoPIT 0 ciclos en un beneficio temporal.
[Frecuencia directa](CAS-WINDOW-FRECUENCIA-ES-r2.md).

TryEnter independiente:32CSpropias y 96 llamadas explícitas pasan. En la fase24 se
cuentan128tentativasCMPXCHG,128 guardas/trabajadores,128avancesEIP y128transferencias
al retorno común;64éxitos/64 fallos. Retornosfree64/other-owner32/recursive32. Las32
entradas extra no se atribuyen automáticamente a las 96 llamadas: inicialización y
otros hilos pueden contribuir. Una tentativa sinabrt puede incluir#UDsíncrona;
no se llama retiro nativo de CMPXCHG.

Las entradas #DB, #UD y #PF seleccionadas son puertas de interrupción con CS8;
sus primeras ventanas de96bytes coinciden original/disco/RAM en dos capturas.
Esto identifica fronteras, no certifica todos sus manejadores ni su recuperación.
El hook #UD de la adaptación está más adelante en la ruta y conserva su auditoría
separada; identidad del prefijo no significa identidad de todo el manejador.

## Contratos normales y obligaciones aún abiertas

- AddLargeStatistic: relación normal de todos los GPR/FLAGS/memoria/retorno y 512 casos.
  Seis órdenes serializados conservan suma final yCFpropio; lector partido negativo
  y56de70intercalados MP de mitadesRMW negativos. Se conservan además210de 252 negativos
  MP y ocho historias linealizables del padre, sin repetirlos.
- Enter/Leave NTDLL: libres/recursivos en los dominios registrados,512 casos cada uno.
  Handoff 20 órdenes válidos; dos contraejemplos al moverOwnerstore y16al perderRMW
  atómico. Evento diferido:20 publicaciones correctas;36 negativos al quitaratomicidad
  y20al interpretar el valor viejo de CMPXCHG como booleano. ZwCreateEvent/ZwSetEvent
  y el cierre del perdedor conservan sus obligaciones reales.
- PrepareWrite rápido: cuatro ramas usuario/kernel×PFN bajo/alto, ocho GPR, FLAGS,
  retorno y 248 bytes declarados;256 casos. Guardas:29caminos y 680 casos, con12válidos,
  488rechazos,144ausencias y 36 lecturas. No se simula éxitoMM/COW ni se quitan permisos.
- Cinco escalares kernel:1280 casos del trabajador y1280de composición completa
  desde la entrada seleccionada, descargando la precondición del auxiliar real.
  Exchange lee antesCLI y tiene doslecturas; CASfallido lee dos veces y no escribe.
  El dominio de pila conservador se declara; el contraejemplo del dominio amplio
  se conserva.
- Compare64:512 casos nuevos en cuatro particiones de punteros exactamente iguales,
  con sus bytes compartidos. No se certifican todos los alias físicos de VAdistintas.
- Try386: marco realESP=EBP,IF=0/DF=0, dos caminos y 256 casos nuevos; fallo doslecturas,
  ceroescrituras. El primerfragmento de 256 casos que excluíaESP=EBP se conserva con
  su alcance limitado. Retorno común:256 casos y relación hasta antes de IRETD, sin APC
  ni restauración de registros de depuración; segmentación y descriptores yaaccedidos asumidos.
- Tres XADD reales: EB739/EB880/EBC63, relaciones normales de marco completo y768
  casos nuevos. Una lectura/una escritura, EAXviejo, suma en memoria, EIP+3 y seis
  FLAGS aritméticas en la imagenusuario; otros bits se conservan como imagen.
  Guardas, COW, retornoIRET y entrega de excepciones aún no están compuestos.
- Servicio privado completoFA080: cuatro caminos normales,512 casos; variantePFN
  cuatro caminos/512 casos, rechazo 256 pares y prefijo público 128 pares hasta588C2.
  Se conserva el cuerpo nativo de respaldo sin inventar un stub exitoso.

Los modelos normales son de memoria lineal explícita. Las trazas PFN prueban orden,
anchura, dirección y valor de datos en cuatro pares normales y un rechazo. No
incluyen por sí solas pagewalk, accessed/dirty, MMIO, alias físicos arbitrarios,
fallos, NMI o vidaútil. [Alcance de memoria](MEMORY-MODEL-SCOPE-ES-r2.md).

CLI limita interrupciones enmascarables del CPU local; no cierra MP, NMI, DMA ni
participantes ajenos. LOCK/XCHG tampoco demuestran reclamación o generación de un
objeto. [Manual80386: LOCK](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm).

## FLAGS, aritmética y observabilidad

Se separan FLAGS vivas del kernel, imagen guardada del usuario y PUSHFD temporal.
CF del servicioQSI indica atención; el sufijoK32 reconstruye la comparación y puede
devolverCF1 tras entrar conCF0atendido:133de 512 casos del sufijo lo ejercitan.
El servicio privado escribe el valor anterior incluso en mismatch; el trabajador
kernel y el asistenteTry fallidos no escriben el destino. No se unifican esos trazos.

XADD suma todos los operandos con sus FLAGS deADD; INC/DEC posteriores preservanCF.
En el Decrement deK32,CFfinal esOld!=0 y complementa el borrow deSUB para todos los
valores 32 bits. No se reemplaza por las flags de un DEC o SUB supuesto equivalente.
Las 80capturasWindows conservan también bits noaritméticosvisibles por PUSHFD202h.

LAHF/SAHF transporta cinco flags y usaAH; no restauraOF/IF. La construcción
LAHF/SETOAL/ADDAL,7F/SAHF conserva seis aritméticas siAX está disponible, pero cambia
residuo de pila y necesita su contrato de control. Cuatro ventanas nativas conCLI
impiden una sustitución automática. [LAHF](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LAHF.htm),
[SAHF](https://www.scs.stanford.edu/05au-cs240c/lab/i386/SAHF.htm).

El candidato AddLarge existente conserva su negativo de doslecturas frente auna.
Una intervención abstracta que cambia el argumento tras la primera lectura deja
memorias0/1 frente1/77, aunque retornoGPR/FLAGS coincida. No es entrega#DBhardware.
En PFN privado, el modelo abstracto de NMI sobre la misma pila guardaFLAGS87h frente83h;
tras continuar coinciden retorno y destino, pero persiste ese residuo. La revisión
posterior de dos capturas muestra que **NT4 selecciona una puerta de tarea paraNMI**,
selector58h/TSS8014B308h/entrada801400ECh; no se aplica allí ese marco de pila.
La entrada coincide original/disco/RAM y llama aHalHandleNMI. La HAL seleccionada
no tieneRET en su CFG normal y acaba en un bucle, con llamadas condicionadas a
bugcheck/debugger. El par abstracto no demuestra un fallo real ni un retorno de
esaNMI al servicio. EDX/FLAGS intermedias distintas requieren analizar contextoTSS,
diagnóstico y recuperación; esos consumidores siguen abiertos. No se certificó
entregaNMI/cambio de tarea, ni se declara imposible todo dominio acotado deR53.
[Corrección y ruta seleccionada](native-NMI/ALCANCE-Y-CORRECCION-ES.md).

Los watchpoints de datos y la diferencia entre fallo/trap no se reducen a registros
finales. [Manual80386: depuración](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s12_03.htm).

## PIT: ciclos del modelo y bytes potenciales

2304 muestras nuevas:1536FLAGS/PFN y768LEA/PFN privado. Se conservan1152del padre sin
repetirlas. Am386DX40, intérprete, CPL0, pagingoff e IRQenmascaradas; ABBA/BAAB,
A/A/B/B, longitudes1024/4096, bootstrap de 10000 y puertas predeclaradas intactas.
No equivalen a tiempo de Windows ni a un386 físico. Tabla deN4096:

| Variante | Ahorro mediano ciclos | IC95% | Bytes potenciales | Decisión |
|---|---:|---|---:|---|
| AND32→AND16+CMP |−2.001116|[−2.003162,−1.997024]|+1|Beneficio falla; negativoNMI|
| LAHF/SAHF, cinco flags |+2.999628|[2.995535,3.001674]|0|Sólo componente; contrato activo pendiente|
| PUSHFD/POPFD→PUSHF/POPF |−4.002232|[−4.002232,−3.998139]|−2|Beneficio falla|
| Seis flags con SETO |−2.999628|[−3.003720,−2.997581]|−5|Beneficio falla|
| LEA del contexto compacta |0.000000|[0,0]|+3|Beneficio falla|
| Quitar máscaraPFN privada |+2.005208|[2.001116,3.001674]|+6|Componente positivo; NMI/consumidores abiertos|

El signo negativo representa penalización. Los p95 de A/A+B/B para N=4096 son≤0.008185
enFLAGS y0.004092enel banco nuevo. MAD/IQR/percentiles y valores sin filtrar están
en los análisis completos y los resúmenes de ambos bancos. MAD=0 enalgunas celdas es
cuantización del modelo, no garantía de ausencia de variación real.

En las comparaciones llamadas «PFN» por los artefactos, el valor es la base física
de página extraída como PTE&FFFFF000h; no es el índice de página desplazado12bits.
El camino alto válido corresponde a bases físicas entre1MiB inclusive y32MiB
exclusive. Los PFN de las MDL conservan su formato propio auditado por separado.

El componentePFNnuevo mezcla cuatro semillas: desglose descriptivo posterior da
~4 ciclos enPFN alto válido y~2enotros; no cambia puertas ni acredita la mezclaPFN
dinámica de Windows. Disposición del código y camino forman parte del componente;
no se atribuyen esos números directamente a toda la función o al sistema.
[FLAGS/PFN](FLAGS-PIT-r2/RESULTADOS-ES.md), [LEA/PFN privado](native-math-PIT-r2/RESULTADOS-ES-r2.md).

caché CPU v55 sigue~60.0007 ciclos de ahorro positivo/~33.9985de penalización fría,
watchpoint 0→1;59 entradas/120.006s observadas. AddLargev55 sigue~3.9981 ciclos/3 bytes,
watchpoint 2→1. No se gastó otra campaña en esos componentes ni en el A/ACAScompleto
cuyo método falló precisión. Tampoco se repitieron las variantes de pila rechazadas.

La LEA distinta investigada aquí usaEDI=EBP−10h trasREP32 y cambia
LEAEDI,[EBP−90h] porLEAEDI,[EDI−80h]. El auxiliar completo529→526B pasa cuatro ramas
y 256 casos nuevos del dominio rápido, pero no ahorra ciclos detectables. No es el
SUBESP→LEA rechazado. Sólo se generaron fragmentos; no se recuperaron bytes reales.

El conjunto elegible para selección binaria permanece vacío. Todas las variables
de candidatos pendientes valen0; no se inventan frecuencias/coeficientes ni se suman
alternativas, beneficios de componentes y cohortes diferentes como ahorro integrado.

## CPU, Windows y estabilidad

La ROM de fallos preparada en v55 sí se ejecutó una vez en v56:10 casos. El primer
análisis encontró4diferencias de palabras altas no reiniciadas por el fixture.
R2propaga estados esperados previos del oráculo, no resultados medidos, comprueba
8 bytes y el estado inicial:10sin discrepancias, sin repetirCPU. RMW#PFclaselectura
es resultado del modelo. No es recuperación de Windows ni certificación de silicio.

Perfil sync-desktop386-r2:16contenciones/recursión,4 hilos×64incrementos y 80capturasAPI
pasan. Timer15,Paints0,Jerrors1: **perfil funcional global fallido**, final43B0BAD0.
Se conservaron journal, delta y negativo. Eventospresentes:39 creaciones/publicaciones,
26Wait/Wake/SetEvent;0perdedoresClose/fallos observados, sin declarar imposibilidad.
Tiempos del invitado de fases0.48/0.015/0.96/0s son reloj grueso, no comparación de rendimiento.

Try independiente pasa según planr2 predeclarado antes de ejecutar, conservando el
fallo anterior y las puertas de integración. No se reinterpreta el planr1 no ejecutado
que exigía éxito global. CASdirecto pasa 1024 llamadas; fase del invitado27/28=0.015/0.0s,
reloj grueso que no sirve como AB. El diagnóstico gráfico r3 no inició antes de
16:00:35UTC por un emulador ajeno: NOT_STARTED_RESOURCE_WINDOW_CLOSED. El último
coordinador terminó a16:00:36UTC y se recogió su salida, sin ampliar plazos.
Paints cuenta sólo la ramaWM_PAINT con BeginPaint no nulo; su cero no distingue
ausencia de mensajes de un HDC nulo. La causa sigue sin identificar; el banco
preparado no aporta evidencia de ejecución. El fallo global anterior permanece.

No se afirma una regresión integrada aprobada. No se probaron nuevas variantes de
arranque/apagado/reinicio/persistencia porque no hubo candidato admitido. No juegos
ni campañaDDRAWBlt repetida; DDRAW queda conservado como línea secundaria.

## MDL, propiedad y principios transferibles

Se conservan los límites originales: encabezado28,PFN4,Size WORD,lookaside 23 páginas/
120 bytes y máximoIoAllocateMdl 16376 páginas. La composición nueva paraLength positivo
demuestra que solicitud, camposizeyPFN caben según esas ramas. No demuestra la
capacidad real devuelta por allocator, residencia o propiedad. Length=0 conserva su
resultadoDWORD40001C/400020 y el preasignado deja ocho bytes sin inicializar.

Las llamadas originales de MDL al lookaside conectan con los SList seleccionados;
no cierran generación, publicaciónIRP o reclamación. IoFreeMdl haceunmapcondicional
ydevolución, sin llamada directa aUnlock enel cuerpo auditado. Existe limpieza parcial
deProbe, pero falta componer todaslasfronterasSEH/progreso. El contexto 128 bytes de
PrepareWrite no es unaMDL. [Obligaciones concretas](MDL/OWNERSHIP-AND-COMPOSITION-ES.md).

Windows 2000 yXP386 pueden reutilizar selección efectiva, SSA/vivacidad individual,
composición de precondiciones, trazas, controlesPIT y separación de participantes.
Se consultaron métodos deWindows 3.1/286/Windows 2000; no se trasladaron binarios,
offsets, estructuras, costesni certificados entre sistemas.
[Principios arquitectónicos](PRINCIPIOS-ARQUITECTONICOS-ES-r2.md).

## Integridad, incidencias y continuidad

Al reanudar v55 se verificaron1006hashes de artefactos,656blobsCAS y la reconstrucción
completa del delta/CRC. La revisión final verifica1005artefactos inmutables,
656blobs y tres copias originales de los documentos de continuidad autorizados.
En CURRENT-STATE e INTERRUPTIONS, un auxiliar normalizó saltosLF aCRLF al añadir
notas. El texto padre completo sigue como prefijo normalizado y sus bytes exactos
se conservan porSHA en copias del recibo/CAS. Los hashes de binarios, pruebas y
mediciones mantienen su exigencia original.

Último delta cerrado:CAS-window386-r1,789537bytes; reconstrucción completaSHA256 y
CRC ZIP verificados y coincidencia con las tres imágenes WORK. El diagnóstico
gráfico no se ejecutó.
Se mantiene una sola WORK y lock antes de preparar. No se detuvo ningún emulador ajeno.

Se preservan UNKNOWN de inyectividadmonolítica, intentoLeaveinconcluso, errores de
fixtures/generadores, dominios corregidos, negativos y resultados censurados del
padre. Hubo un replay accidental de15consultas formales aceptadas; está registrado
y se corrigió con cachéporhash/AST. Ninguna campañaCPU/PIT/Windows aceptada se repitió.
No hubo rechazo de aprobación automática ni intento de eludir controles.

Se mantienen el presupuesto conjunto de15GB, la reserva de25GB y el umbral de35GB
para nuevas imágenes. La cota verificada es4.174.678.524bytes, aproximadamente
4,18GB; había318.540.410.880bytes libres al chequeo. El recibo final recalcula el
presupuesto tras añadir metadatos. Los cuatro módulos conservan sus hashes y se
verificaron806referenciasSMT sin resolverlas de nuevo. La referencia contiene
adaptaciones anteriores; su presencia no admite las propuestasv56.

## Próximas acciones concretas

1. En una nueva sesión autorizada, ejecutar el diagnóstico de pintura r3 no
   realizado, conservando el fallo global y sin repetir CS/API ya aceptados.
   Retomar desde el deltaCAS cerrado, nunca sobre WORK divergente.
2. Para PFN privado positivo, cerrar consumidores de FLAGS/EDX y NMI mediante
   la tarea/TSS/HAL realmente seleccionadas, más fallos y depuración bajo R53;
   conservar el par abstracto con su alcance, sin atribuirlo al vector2 real;
   medir función completa con método materialmente mejorado antes de integrar.
3. ParaMDL/PrepareWrite, componer traducción, COW, progresoSEH y propiedad porobjeto/
   generación. No convertir balances globales o trazas lineales en esos certificados.
4. Mantener fuera de integracióncaché CPU/AddLarge y variantesFLAGS/LEA rechazadas;
   no repetirlas sin hipótesis materialmente distinta. Sólo tras admisión preparar
   varianteprivada y regresiones individuales completas.

Continuidad operativa: [NEXT-ACTIONS.md](NEXT-ACTIONS.md),
[research-queue.json](research-queue.json), [checkpoints/latest.json](checkpoints/latest.json).

## Evidencia de cierre

- [Integridad de módulos, referencias y presupuesto](closure-integrity-final.json).
- [Linaje, copias originales y reconstrucción del último delta](closure-lineage.json).
- [Autorización Performance-R53 ligada a recibos sellados](profile-contract-continuity.json).
- [Incidencias documentales de cierre](closure-preflight-attempts.json).
- [Auditoría de referencias con hash](hash-reference-final.json):9127registros/1778archivos,0problemas.
- [Verificación posterior sin repetir campañas](REPRODUCIR-EVIDENCIA-ES.md).
- [Versiones de evidencia y alcance corregido](evidence-supersession.json).
- [Recibo final con hashes](FINAL-RECEIPT-20261210.json).
