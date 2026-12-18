# AddRef — comparación de diseños de contexto y recuperación

El consumidor real SHELL32 0x28FC..0x2911 conserva ESI, obtiene objeto+12,
llama a Increment y **vuelve a cargar** el contador. Esta recarga permanece:
otro hilo puede modificar el contador entre su incremento y la lectura final.

| Diseño | Ventaja demostrada o esperada | Información / obligación pendiente |
| --- | --- | --- |
| Ventana nativa exacta de siete bytes: MOV ECX,ESI; LOCK ADD [ECX+0],1 | Sin llamada ni #UD; mismo RMW y estado normal seleccionado; recarga conservada | Elimina escrituras de argumento/retorno y cambia puntos de fallo, pila y fronteras de instrucciones; no equivale al SEH bruto original |
| Conservar PUSH/CALL y especializar sólo un auxiliar del consumidor | Puede conservar la geometría inicial de argumento y retorno; evita tocar exportaciones globales | El auxiliar debe preservar sus propios registros/flags, todos sus fallos, marcos y consumidores; compartir geometría no demuestra igualdad de contexto |
| Guardar contexto explícito en una región propia antes de sobrescribirlo | Conserva información no reconstruible para una recuperación local | Esas escrituras pueden fallar, crear alias, consumir pila o ser observadas; requiere propiedad, época y protocolo de publicación de la región |
| Reconstrucción sólo a partir de objeto+12 | Los seis flags aritméticos del ADD específico que produjo ese argumento se reconstruyen | No recupera flags de entrada arbitrarios de una exportación genérica ni reemplaza captura de flags no aritméticos, pila y contexto real |
| Continuar con el original mientras no haya admisión | Mantiene el comportamiento de referencia y permite estudiar un candidato aritmético independiente | No integra la mejora experimental todavía |

La prueba abstracta inicial de endpoint r1 no es un certificado independiente:
comparaba expresiones iguales. Se conserva como hipótesis y se sustituye para
la evaluación por el modelo r2 que decodifica MOV/LOCK ADD, comprueba el evento
RMW antes de una escritura concurrente posterior, compara registros/memoria y
flags, y rechaza una mutación de delta. Tampoco r2 demuestra el consumidor entero.

En memoria propia, RW, bloqueada y viva, el componente nuevo pasó ocho pares de
estados de borde, incluidos los registros y EFLAGS capturados. Dos cohortes de
cuatro trabajadores comprobaron el balance de referencias bajo un ancla del
llamador. Se trata de un fixture con vida útil controlada, no del constructor y
destructor reales de SHELL32 ni de todos sus llamadores.

El modelo de propiedad exige que cada trabajador tenga una referencia válida,
que la referencia ancla siga viva, que no haya desbordamiento del contador en
las transiciones de propiedad y que no se desmapee o cambie el objeto. Esas
hipótesis tienen dominios SAT; no se deducen de que la dirección aparezca en una
fotografía. Los 510 objetos observados y sus 87 reutilizaciones aportan evidencia
acotada, no un certificado global de todas las épocas MM.

Se conservan contraejemplos SAT para omitir la recarga y para un observador de
la escritura de argumento eliminada. El fallo de pila anterior a la operación,
las guard pages, COW, permisos, reinicio, suspensión, desenrollado y depuración
siguen requiriendo un contrato del consumidor exacto. Una proyección lógica del
arnés v48 no es el contexto SEH bruto.

No se instala un traductor ni se modifica SEH o depuración general para ocultar
diferencias. La ventana nativa se conserva como candidato fuera de línea y como
componente privado. Su admisión para SHELL32 del sistema continúa bloqueada.
