# Modo usuario · edición instalada de NT 4.0

## Qué se examinó

Astra leyó el sistema FAT16 del [checkpoint de v58](../performance-v58/atomic-kernel-TF386-r1-compact-checkpoint.json). SHA-256 del disco lógico según [dll.json](../astra-nt4-20261213/dll.json) `b5549e858f87ec9296a1fbfcb9e57621af88de2f2152c362109c55928a7e9609`. El análisis cubre DLL del primer nivel de WINNT/SYSTEM32, sin subdirectorios. Incluye módulos que pueden tener uso nativo o de sistema. No cubre todos los ejecutables ni garantiza que cada archivo se ejecutara en CPL3.

Se encontraron 397 archivos, 368 PE y 29 sin firma PE reconocible. Se decodificaron núcleos 0F en secciones ejecutables respaldadas por archivo. Los prefijos se resolvieron por el recorrido cuando fue posible. El recorrido directo parte de exportaciones y entrada, después de punteros HIGHLOW. Un puntero relocalizado puede ser dato. Las transferencias indirectas no se cierran por completo. Una coincidencia interna se refiere a la decodificación conocida. Mantener los casos sin resolver.

| Familia | Núcleos | Exportación o entrada | Solo raíz HIGHLOW | Interior de otra instrucción | Sin resolver |
|---|---:|---:|---:|---:|---:|
| XADD | 677 | 7 | 43 | 490 | 137 |
| CMPXCHG | 174 | 5 | 30 | 42 | 97 |
| CMPXCHG8B | 10 | 2 | 0 | 0 | 8 |
| Total | 861 | 14 | 73 | 532 | 242 |

El cruce con [v42](../atomic-ras-v42/qualified-user-sites.json) permitió vincular 179 sitios por identidad de imagen. De ellos 14 aparecen en el primer recorrido, 51 solo desde HIGHLOW, 112 siguen sin resolver y 2 aparecen dentro de otras instrucciones. No confundir los 179 históricos con el conjunto bruto de 861. El análisis de memoria compara fragmentos relocalizados por instancia identificada con nombre y tamaño de imagen. Una página ausente no demuestra código eliminado.

## Nueve DLL solicitadas

Los importados son entradas de importación por nombre que contienen Interlocked. En el conjunto completo hay 93 DLL con alguna de estas importaciones. La columna de recorridos cuenta núcleos estáticos, no intentos dinámicos.

| DLL | Exportados | Importados | Núcleos | Recorridos desde entrada o HIGHLOW | Internos | Sin resolver | Instancias v58 |
|---|---:|---:|---:|---:|---:|---:|---:|
| NTDLL | 0 | 0 | 21 | 9 | 12 | 0 | 6 |
| KERNEL32 | 5 | 0 | 9 | 6 | 3 | 0 | 5 |
| USER32 | 0 | 0 | 10 | 0 | 1 | 9 | 5 |
| GDI32 | 0 | 1 | 0 | 0 | 0 | 0 | 5 |
| ADVAPI32 | 0 | 0 | 4 | 0 | 4 | 0 | 5 |
| RPCRT4 | 0 | 5 | 3 | 0 | 3 | 0 | 5 |
| OLE32 | 0 | 3 | 4 | 0 | 3 | 1 | 0 |
| COMCTL32 | 0 | 1 | 1 | 0 | 1 | 0 | 3 |
| MSVCRT | 0 | 2 | 3 | 0 | 3 | 0 | 4 |

### Ejecución histórica enlazada por imagen y bytes

Fuente [user-coverage.json](../astra-nt4-20261213/user-coverage.json), cohorte am386-dx40-performance-v43-B6. Se excluyeron diez filas sin vínculo suficiente. La columna filtrada descarta fases cuyo nombre empieza por DIAGNOSTIC_BENCHMARK. Puede incluir arranque o trabajo sin etiqueta. Los números cuentan #UD registrados, sin denominador de tiempo ni atribución a una sesión de escritorio típica.

| Módulo y RVA hex | #UD | Sin fases diagnósticas | Implicación |
|---|---:|---:|---|
| KERNEL32 511A | 13.643 | 5.419 | Increment devuelve el resultado ajustado |
| KERNEL32 512E | 14.209 | 5.985 | Decrement devuelve el resultado ajustado |
| KERNEL32 5169 | 28.781 | 4.109 | ExchangeAdd devuelve el valor anterior |
| KERNEL32 5143 y 5159 | 8.224 cada uno | 0 | Colas antiguas ejercitadas por diagnóstico |
| NTDLL 5440 y 54A9 | 521 cada uno | 521 cada uno | Bloqueo y desbloqueo de heap. MOV AL,1 deja parte de EAX viva |
| NTDLL 7716 | 100 | 100 | TryEnter, analizar retorno y contención |
| NTDLL CDC4 | 26 | 26 | Publicación, conservar orden y resultado anterior |
| CSRSRV 2179 | 167 | 167 | Primer sitio de XADD contextual |
| CSRSRV 21C6 y 21DA | 1 cada uno | 1 cada uno | Incrementos poco observados |

**Procedencia.** En esta edición KERNEL32 concentra las cinco exportaciones Interlocked encontradas. Los cuerpos 5110, 5124 y 5160 conservan el patrón XADD histórico. Los puntos 5138 y 514C desvían a los adaptadores de Exchange y CompareExchange. La selección 1 da paso a XCHG en el primero y a un servicio privado en el segundo. Los fragmentos del antiguo CMPXCHG siguen en disco y en la captura. Su presencia y las fases de diagnóstico no justifican optimizar esas colas primero. Consultar [linaje v55](../performance-v55/user-HAL-route-lineage.json) y [selectores y tablas](../astra-nt4-20261213/user-edges.json).

**NTDLL.** No hay exportación Interlocked por nombre en el inventario. Hay nueve sitios internos alcanzables sintácticamente. Para 768D, CD56 y CD80 no hay recuento ligado en esta cohorte. Los dos CMPXCHG8B en 375F4 y 37616 aparecen en cinco de seis instancias de v58 con una página ausente. En las dos capturas, 24 combinaciones de proceso y guarda muestran el byte de función en cero y los prefijos coinciden. El flujo desde 2F4CB y 2F54F predice omitir las llamadas si se alcanza la guarda. No se midió esa frecuencia. No usar esos dos opcodes como justificación de una sustitución general.

## Equivalencia contextual privada

Para memoria M y registro fuente inicial d, XADD escribe M+d y devuelve M en la fuente. INC o DEC posterior produce M+d en EAX y conserva el CF de la suma. Deben coincidir CF, PF, AF, ZF, SF y OF al punto de uso. Las formas de cinco bytes de [contexts.json](../astra-nt4-20261213/contexts.json) conservan LOCK en RAM ordinaria de 32 bits. No se escribieron en las DLL.

| Caso | Forma estudiada | Límite |
|---|---|---|
| d = +1, luego INC | LOCK ADD con desplazamiento cero y +1 | La suma reproduce las seis banderas. EAX queda en +1 hasta su sobreescritura |
| d = −1, luego DEC | LOCK SUB de 1 seguido de CMC | DEC exige AF de resta. CMC invierte el préstamo para recuperar CF de la suma. Los estados entre ambas instrucciones difieren |
| INC o DEC aislado | Control negativo | Conserva CF entrante, que puede diferir del CF de XADD |
| ADD de −1 aislado | Control negativo | AF es opuesta a la del DEC posterior |
| Resultado completo o parte alta viva | Control negativo | KERNEL32 necesita el retorno y MOV AL,1 no mata los 24 bits superiores |

Se conservaron 13 consultas Z3 con controles positivos y negativos y 1.536 pares Unicorn en seis puntos. En CSRSRV, 2179 converge tras XOR o MOV en 21FE o 218F, 21C6 en 21D7, 21DA en 21E4 y 2211 en 2222. En NTDLL, CD56 y CD80 requieren entrar en RtlRaiseStatus hasta 2940D. El estado intermedio de EAX sí difiere. Revisar las excepciones y observadores antes de la convergencia, incluidas las lecturas y la pila de la continuación.

En CSRSRV los operandos de 2179, 21C6 y 2211 apuntan al RVA 7874 y el de 21DA a 7870. Son objetos alineados en .data en la captura de csrss.exe. Los aparentes saltos 21CF y 221A se decodifican dentro de inmediatos HIGHLOW de MOV en 21CB y 2216. La RAM confirma los operandos. Persisten las obligaciones sobre entradas alternativas, PTE, vida, alias y reanudación. CSRSRV carece de directorio LoadConfig en esta imagen. KERNEL32 y NTDLL sí tienen tablas LOCK. No trasladar las reglas del cargador de una DLL a otra.

El [banco privado](../astra-nt4-20261213/contextpit/am386-dx40/analysis.json) midió cerca de 268 ciclos de separación respecto de una excepción sintética a CPL0. Solo comparar las formas en ese dominio. No se midió el manejador de NT4, CPL3, la transición real de privilegio ni un ahorro total por proceso.

**Decisión para Sol.** La concentración local de exportaciones facilita acotar el estudio de retornos. En cambio, la oportunidad inmediata para sustitución contextual está en CSRSRV. No hay evidencia para afirmar que XP o Windows 2000 compartan esas ubicaciones o que el problema completo sea más sencillo. Reutilizar separación de costes, pares balanceados y controles negativos. No heredar estructuras, certificados, tablas de locks privadas por DLL ni reescritura global.
