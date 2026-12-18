# NMI seleccionada en NT4: puerta de tarea y alcance de los negativos

La revisión del último snapshot descubre una condición que no estaba modelada en
los pares abstractos de pila. Se preservan esos resultados matemáticos y sus bytes;
no se presentan como una entrega real de la NMI seleccionada por esta imagen NT4.

## Vinculación nueva, sin ejecutar ni inyectar una NMI

En las capturas v55 seleccionada y v56 CAS, IDT=80036400h y GDT=80036000h. El vector2
es una **task gate**, tipo5, selector58h. Sus campos offset no designan el manejador.
El descriptor GDT58 apunta a la TSS8014B308h; ésta selecciona EIP801400ECh,
CS8 y ESP8011B43Ch. La entrada kernel400EC..40164 coincide con el NT4 original,
la imagen instalada y la RAM. Llama al importHalHandleNMI mediante801448A8h.

PCR.TSS=8001D000h concuerda con GDT28, descriptorbusy. No se capturó el registroTR
oculto del CPU: esa concordancia no se etiqueta como una lectura directa deTR.
Los campos dinámicos de la TSS actual pueden contener valores antiguos o no
inicializados; no son un snapshot de los registros vivos antes de una NMI.

Una puerta de tarea causa cambio de tarea y guarda el contexto saliente en su TSS;
el retorno conNT utiliza otra mecánica que el IRET sobre un marco de interrupción
en la pila corriente. [Manual80386: cambio de tarea](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s07_05.htm),
[tareas de interrupción](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_06.htm).

## HAL efectiva y límite de retorno

La IAT residente selecciona HalHandleNMI80012CF2h de la HALUP auditada. Los323bytes
hasta2E34 coinciden disco/RAM en ambas capturas. El CFG estático con llamadas
opacas que retornan no contieneRET; su terminal es el bucle propio2E33. Hay
caminos condicionados haciaKeBugCheckEx yKeEnterKernelDebugger. La entrada kernel
contiene código posterior de retorno por tarea, pero eso no demuestra que esta
HAL vuelva normalmente.

No se ejecutaron NMI, puertos, debugger o bugcheck. No se certifican tareas anidadas,
fallos durante el cambio de tarea, estado oculto, volcados o efectos de los callees.
Otra HAL/plataforma necesitaría su propia vinculación y contrato.

## Qué corrige y qué sigue pendiente

Los negativos `PFN-word/NMI-residual-counterexample.json` y
`fast-PFN/NMI-residual-counterexample.json` describen una intervención abstracta
con un marco en la misma pila y un manejador vacío que retorna. Demuestran que
igualar registros finales no basta bajo **ese modelo**. No demuestran que el vector2
real de NT4 guardeFLAGS87h/83h en esa pila y luego vuelva al servicio.

El segundo par sigue mostrando diferencias reales de EDX yFLAGS intermedias para
los bytes comparados. El análisis nativo debe seguirlas hacia el contextoTSS y
sus consumidores de recuperación/diagnóstico, con el mapeo dePC de cada versión.
No se inventa un fallo funcional de NT4 ni se demuestra continuidad por ignorar
ese contexto. Tampoco se añade la TSS o memoria residual al conjuntoR permitido.

La máscaraPFN sigue sin admisión: consumidores necesarios, cambio de tarea/fallos,
depuración, traducción, vida útil y medición de la función completa no están cerrados.
El par abstracto por sí solo no prueba que toda aplicación acotada dePerformance-R53
sea imposible. AND16 yLEA conservan además sus fallos de beneficio medido.

Evidencia: `taskgate-source-binding.json`, con hashes de capturas, descriptores,
instrucciones nativas y CFG. No se repitió ninguna prueba aceptada ni se modificó
IDT, GDT, TSS, HAL, kernel o el contrato.
