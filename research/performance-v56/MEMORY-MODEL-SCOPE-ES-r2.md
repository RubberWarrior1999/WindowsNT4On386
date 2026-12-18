# Alcance de memoria de las pruebas v56

Las igualdades simbólicas se demuestran en el modelo explícito empleado: bytes
direccionados por direcciones lineales, registros y FLAGS definidos, con regiones
cuya inyectividad lineal y accesos se justifican. Los bancos Unicorn usan sus
fixtures de memoria y segmentos. Esto no convierte automáticamente esas igualdades
en una certificación de todos los mapeos físicos de Windows.

Las cuatro particiones nuevas de Compare64 permiten que varios operandos tengan
exactamente el mismo puntero y comparten sus bytes en el modelo y en el banco.
No demuestran todas las situaciones de dos direcciones virtuales distintas que
apuntan al mismo PFN, ni solapamientos no alineados fuera del dominio registrado.

Las trazas nuevas del servicio PFN comparan en orden cada lectura y escritura
explícita, su dirección lineal, tamaño y valor, bajo el dominio ordinario del
modelo. Son una obligación más fuerte que la igualdad del estado final. No
incluyen por sí mismas los accesos implícitos de traducción, bits accessed/dirty,
segmentación, MMIO, fallos o intervención concurrente.

Si dos ejecuciones reales producen la misma traza de accesos y comparten una
traducción estable, la misma secuencia de escrituras mantiene igual la memoria
física, incluso cuando existen alias de direcciones. La igualdad se conserva
después de cada acceso correspondiente. Esta observación condicional no demuestra
que nuestros programas produzcan esa traza bajo todo alias físico: esa premisa
requiere composición adicional con las traducciones, coherencia y vida útil reales.
No se aplica suponiendo una traducción inyectiva que Windows no haya demostrado.

Los fixtures con paging desactivado no validan COW o residencia del sistema. Los
diez controles de fallos de la ROM utilizan sus propias tablas y recuperación,
fuera del contrato ordinario residente de las API. Las pruebas de Windows observan
el modelo Am386 y los objetos privados de cada banco; no son pruebas de silicio.

Las MDL, los PFN y el contexto temporal de128bytes conservan obligaciones propias
de capacidad, propiedad, referencias, permisos y liberación. Un balance global de
llamadas, una región lineal disjunta o una traza normal no cierra esas obligaciones.

Esta aclaración no cambia Performance-R53, Strict ni sus condiciones de admisión.
Ningún candidato recibe una excepción nueva a las garantías de memoria. Los
negativos de NMI, pila residual, depuración e intervención permanecen abiertos.

Corrección posterior de alcance: los paresNMI de pila son modelos abstractos,
no entregas de la rutaNT4 seleccionada. Las capturas nuevas muestran taskgate2/
TSS yHAL propia; no se deduce allí un residuo sobre la misma pila ni retorno del
manejador. La composición pendiente debe usar ese mecanismo. Véase
`native-NMI/ALCANCE-Y-CORRECCION-ES.md` y su vinculación por hashes.
