# WIN32K · primeros 90 minutos de Sol

**Primera acción técnica.** Abrir [branch-input.json](../session-30min-20261212/branch-input.json), [bindings.json](../session-30min-20261212/contracts/bindings.json) y [plan.json](../astra-nt4-20261213/winpit/am386-dx40/plan.json). Confrontar W1 contra la imagen y la RAM previamente identificadas. Verificar la cadena pasando por 1280E0 antes de evaluar 1280FB. Repetir el análisis de propiedad para W2 y W3 por separado. No lanzar el PIT anterior.

## Mapa de sitios

Todos los números de dirección en las tablas son RVA hexadecimales de WIN32K. La captura usa base A0000000. Los recuentos son entradas de la cohorte v57 a PrepareWrite. No son éxitos ni frecuencias universales. Los tres casos cubren 40.482 de 201.535 entradas. Las rutas C3494 y C3470 tienen otra forma y quedan fuera del bloque.

| Caso | CMPXCHG histórico | Desvío actual | Paso NOP y JMP | Prefijo seleccionado | Retorno del auxiliar | MOV EBX,EAX | JNE tomado | Entradas |
|---|---|---|---|---|---|---|---|---:|
| W1 | C34F2 | C34F1 | 1280E0 | 1280FB | 128127 | C34F6 | C3556 | 21.439 |
| W2 | C35DB | C35DA | 128160 | 12817B | 1281A7 | C35DF | C3627 | 13.736 |
| W3 | C369F | C369E | 1281E0 | 1281FB | 128227 | C36A3 | C36D9 | 5.307 |

| Caso | Comparación y lectura | Escritura si coincide | Segunda lectura si difiere | JNE sin tomar, siguiente PC | Bytes diferentes del desvío |
|---|---|---|---|---|---:|
| W1 | 12812A | 128133 | 128137 | C34FA | 2 |
| W2 | 1281AA | 1281B3 | 1281B7 | C35E3 | 1 |
| W3 | 12822A | 128233 | 128237 | C36A7 | 1 |

La primera columna de accesos parte del retorno del auxiliar +3, la segunda de +12 y la tercera de +16. Corroborarlas en ambas variantes antes de usar puntos de observación. El primer MOV del llamador conserva las banderas para JNE. El retorno del bloque al llamador no equivale al retorno interno de PrepareWrite.

## Separar cuatro alternativas

- **stock** conserva la ruta adaptada de referencia. El 386 entra con dos cargas de [ECX+4], limpia el bit 15 en EAX y lo fija en EBX. No fusionar esas cargas, que podrían observar valores distintos. El auxiliar se resuelve por IAT A0127C14 hacia 801F2C40 en la captura. Comprobar su identidad y su punto de retorno. No eliminar sondeo, comprobaciones ni manejo de fallos.
- **direct** evita un NOP y un JMP y mantiene el cuerpo auxiliar. El destino recorre el prefijo 386 ya seleccionado. Conservar la tabla de seis prefijos LOCK, todos los destinos previos y la selección válida de CPU. En W1 cambian dos bytes del desplazamiento. El [modelo de mezcla](../astra-nt4-20261213/boundaries.json) permite destinos A0127FFB y A01281E0, este último coincide con el paso de W3. Es una prueba negativa abstracta. En W2 y W3 cambia un byte, lo que tampoco prueba publicación segura. Evaluar solo copias privadas estáticas.
- **eax11** comprime la selección de FLAGS de 16 a 11 bytes. Para F guardado y N de la comparación usa `F XOR ((F XOR N) AND 0x8D5)`. POP EAX permite AND de acumulador. En desigualdad EDX conserva la segunda lectura y se actualiza el EAX guardado. Se elimina una escritura intermedia de la imagen privada de FLAGS. Quedan cinco bytes potenciales por sitio. Preservar el límite del bloque siguiente, POPAD, POPFD y salida común.
- **both** une las dos modificaciones. Tiene medición específica. Para aislar cambios comparar stock/direct, stock/eax11, stock/both y direct/both en cada salida y tamaño. Una ventaja temporal no resuelve un fallo de recuperación.

## Contrato y casos de corte

Mantener pila propia y disjunta, memoria ordinaria, mapeos estables, segmentos planos y ausencia de alias físicos con pila, código e IAT. Declarar por separado accesos divididos y cruces de página. En igualdad la traza de destino del respaldo software es lectura de 32 bits seguida por escritura de EBX. En desigualdad son dos lecturas de 32 bits sin escritura al destino. Con memoria estable, EAX devuelve el valor anterior. El resultado aritmético de EAX de entrada menos la primera lectura determina CF, PF, AF, ZF, SF y OF. Verificar después de POPFD, antes y después de MOV y en ambos destinos de JNE. Comparar GPR, ESP, pila viva, DF, IF y el resto permitido por el contrato. La máscara aritmética no cubre todo EFLAGS.

| Corte que falta enlazar con NT4 | Qué recoger | Criterio de rechazo o bloqueo |
|---|---|---|
| Rechazo o fallo durante PrepareWrite | Dirección, ancho, marco, PC lógico, retorno o propagación original y permisos | Acceso adelantado, estado perdido o ruta de recuperación sin identificar |
| Primera lectura | Imagen previa del comparando y destino, IF, excepción, PC de reanudación y resultado | Se escribe antes de autorizar, se omite la comparación o se cambia el destino |
| Segunda lectura tras desigualdad | ZF de la primera comparación, posiciones de EAX, ECX y EDX, marco usado por el manejador y destino de JNE | Consumidor interpreta el temporal como valor anterior, se pierde la segunda lectura o cambia la rama |
| Escritura tras igualdad | Valor propuesto, confirmación de compromiso, reinicio y estado tras POPAD y POPFD | Doble escritura, escritura parcial visible, recuperación incorrecta o éxito falso |
| Salida y observadores | Contexto de interrupción, IF entrante 0 y 1, primer consumidor, alias, escritores posibles | Interferencia no serializable dentro del dominio autorizado, IF o FLAGS requeridas distintos |

La primera comprobación es documental y de flujo. Si no se dispone de imágenes y trazas autorizadas que demuestren el comportamiento de un manejador nativo, conservar la obligación abierta. Un fallo de protección simulado en Unicorn con reintento del mismo PC solo prueba ese modelo. No exigir identidad de depuración a menos que una diferencia afecte a un consumidor real.

**Límite UP y MP.** El [análisis histórico](../session-30min-20261212/contracts/RESULTADO.md) cubre 136 pares PC/IF del auxiliar. Hay STI antes del compromiso. El retorno normal se alcanza con IF0 en el modelo. Se conservaron 278 interposiciones serializables con IF1 y 180 escrituras forzadas no serializables con IF0 fuera del dominio. Con memoria y comparando 3, propuesta 9 y escritor de 7 entre lectura y escritura, éxito y valor final 9 no admiten orden serial. CLI local no excluye otra CPU, DMA o NMI. El NMI real pasa por task gate, TSS y HAL. No trasladar a esa ruta un modelo de misma pila.

## Resultado de referencia del banco

Ahorro mediano de stock frente a both, en ciclos del modelo Am386 DX/40 por invocación, con intervalos bootstrap del 95 % entre corchetes. El intervalo describe repetibilidad del banco. No es una proyección de rendimiento de NT4.

| Caso | Igual 128 | Igual 512 | Desigual 128 | Desigual 512 |
|---|---|---|---|---|
| W1 | 17,024 [16,958–17,089] | 17,007 [16,991–17,048] | 16,991 [16,893–17,024] | 17,007 [16,975–17,016] |
| W2 | 16,991 [16,958–17,057] | 17,007 [16,983–17,024] | 17,024 [16,958–17,024] | 16,983 [16,975–17,016] |
| W3 | 16,991 [16,926–17,024] | 17,007 [16,991–17,024] | 17,024 [16,991–17,024] | 16,999 [16,975–17,007] |

Ver [48 contrastes](../astra-nt4-20261213/winpit/am386-dx40/analysis.json) y [comprobación diferencial](../astra-nt4-20261213/differential.json). En cada sitio hubo 768 entradas diferenciales, 394 iguales y 374 desiguales, en cuatro variantes. Los 768 estados de entrada al auxiliar coincidieron por variante. Este comparador usa un retorno abstracto satisfactorio. El PIT incluye el auxiliar de 529 bytes y salidas sintéticas.

## Orden de los 90 minutos

| Minutos | Decisión y artefacto sugerido |
|---|---|
| 0–15 | Verificación, mapa W1–W3 y hash de entradas. Registrar diferencias entre disco, RAM y modelo privado |
| 15–35 | W1 primero. Propiedad del desvío, entradas alternativas, tabla LOCK, relocalizaciones, referencias relativas, selección temprana y mezcla de desplazamientos |
| 35–60 | W1. Auditar los cortes de recuperación con atención a segunda lectura y escritura. Separar direct de eax11 |
| 60–80 | W2 y W3. Instanciar obligaciones en cada dirección, acreditar consumidores y límites sin copiar el certificado de W1 |
| 80–90 | Registrar dictamen por sitio y variante, hashes, negativos y siguiente acción. Pasar a X1 aunque queden obligaciones abiertas |

Usar [plantilla de resultados](WIN32K-REGISTRO.csv) copiándola al directorio de Sol. Conservar el original vacío de resultados futuros. Si EAX11 queda bloqueado, estudiar direct de forma independiente. Si falla la selección o publicación, conservar stock y valorar únicamente el epílogo. No certificar huecos sin propiedad, ni dar por eliminado el trampolín mientras siga usándose el auxiliar.
