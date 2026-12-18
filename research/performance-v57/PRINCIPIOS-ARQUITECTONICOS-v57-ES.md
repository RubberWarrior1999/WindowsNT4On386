# Principios de v57 para NT4, Windows 2000 y XP386

El traslado propuesto es del método de investigación. Ningún binario, offset, estructura, medida ni certificado de NT4 se considera válido para otro sistema.

## Selección y alcance

La captura nueva de NT4 confirma que los cinco saltos escalares llegan al cuerpo activo, omitiendo sus prefijos de comprobación. Una oportunidad de quitar saves dentro de esos prefijos queda en baja prioridad para esas entradas. Hay que repetir la identificación de imagen, inicialización, bytes residentes y ejecución efectiva en Windows 2000 y XP386.

La frecuencia nueva de PrepareWrite corresponde a201497entradas observadas en una cohorte, distribuidas entre kernel, WIN32K y NTFS. No son retornos ni una frecuencia universal. El bucket0 incluye períodos sin fase, y no se interpreta como arranque completo. Los valores de otras cohortes se conservan separados.

## FLAGS, pila y frontera atómica

En el AddLarge original de NT4, SUB ESP,8 precede a PUSHFD. La obligación incluye las flags aritméticas de esa resta y las banderas de control originales. El negativo LEA anterior ya mostraba esta dependencia; el banco nuevo la confirma y corrige su primer oracle, que había supuesto flags de entrada. Para otro sistema hay que localizar nuevamente cada definición de flag y cada consumidor.

La variante de epílogo POP conserva el prefijo completo con CLI, accesos compartidos y POPFD. Su transformación ocurre después de restaurar las flags. La prueba normal preserva ocho GPR, FLAGS, RAM completa y el orden de accesos. La prueba de vivacidad separa los valores ya consumidos de los que permanecen a partir de ESP. Es condicional al contrato del handler; no certifica todos los IRQ ni identidad de memoria residual tras una interrupción. POP de registro no modifica flags y avanza ESP después de consumir la cima. [Manual80386: POP](https://www.scs.stanford.edu/05au-cs240c/lab/i386/POP.htm).

CLI actúa sobre IF en el procesador que lo ejecuta. La protección frente a otros procesadores, NMI o escritores ajenos al protocolo requiere sus propias garantías. La optimización mantiene los controles originales; no transforma un protocolo UP en MP. [Manual80386: CLI](https://www.scs.stanford.edu/05au-cs240c/lab/i386/CLI.htm).

## Trabajo redundante y observadores

Zero23 elimina nueve escrituras de cero sobre campos que se sobrescriben antes de su consumo ordinario. Usa identidades de direcciones para mantener529bytes y conservar todo el sufijo. LEA calcula el desplazamiento y no cambia flags; eso permite compactar el cálculo sin sustituir SUB cuando sus flags sí se consumen. [Manual80386: LEA](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LEA.htm).

Para otro kernel hay que reconstruir la vivacidad, los segmentos efectivos, el dominio de alias y todas las fronteras excepcionales. El contexto temporal128B de esta adaptación no es una MDL ni un CONTEXT portable. Una reducción de pasos de depuración no es un rechazo automático: R53 permite representaciones distintas, con continuidad demostrada de los consumidores necesarios.

## Vida útil y medición

Equilibrar asignaciones y liberaciones no identifica generaciones. La observación preparada para MDL correlaciona hilo, nacimiento, frame, retorno, dirección y proveedor. Una dirección puede reutilizarse antes de que IoFreeMdl haya retornado; el punto de disponibilidad del proveedor no se inventa a partir de ese retorno. Los eventos incompletos, frames sin pareja y límites de captura se registran como censurados.

Los ahorros PIT nuevos corresponden al modelo Am386DX40 y a sus bancos completos con costes comunes incluidos. No se trasladan al silicio ni a otro Windows. Los bytes reducidos del fragmento, los bytes realmente recuperados del PE y la RAM residente recuperada siguen siendo magnitudes diferentes.


## Actualización con resultados cerrados 2026-12-11T00:46:36.545519+00:00
La cohorte nueva201535 satisface porhit alineación4/no-wrap/SavedESP yregistraTRcache28/base8001D000/limit20AB. Esto no se transfiere a otro Windows ni prueba entregaNMI. La calificación LTR modificaGDTdespués de cargarTR para distinguir caché del descriptor.
ENTER20 mantiene529bytes y mide~63ciclos frente al original, con prólogo y lectura adelantada que requieren contratos propios. CALLnext conserva su PC y residuo de pila: acortar un prólogo que materializa EIP puede alterar memoria aun al devolver los mismos registros. Se movieron operaciones existentes para conservar esa posición; no se supone que ENTER sea más rápido por ser más corto.
MDL nuevo conserva identidad no calificada como incertidumbre:907alloc/free brutos no prueban vida útil;36reuses sin free unido sí tienen free bruto sin identidad calificada. No se fuerza unión ni se llama corrupción al límite del observador.
Para Windows2000/XP386 se reaplican estas preguntas y mediciones sobre sus propias imágenes; ningún byte, estructura, offset ni certificado se traslada.
