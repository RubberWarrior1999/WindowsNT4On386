# Sesión autónoma de 5 horas: NT4 Performance v59

Continúa trabajando de manera autónoma, sostenida e iterativa durante una nueva ventana autorizada de cinco horas desde el momento de inicio.

Retoma exactamente desde el cierre verificado de Performance v58, utilizando:

- INFORME-v58-ES.md.
- NEXT-ACTIONS.md.
- PRINCIPIOS-ARQUITECTONICOS-v58-ES.md.
- FINAL-RECEIPT-20261211.json.
- research-queue.json.
- admission-ledger-final.json.
- report-evidence-current.json.
- closure-integrity-final.json.
- Los checkpoints y contratos anteriores.

Verifica inicialmente la integridad de WORK, las referencias protegidas y el recibo final.

Conserva Performance-R53, Strict, ISO v25, las versiones anteriores, las mediciones aceptadas y todos los resultados negativos.

El objetivo principal es transformar los resultados positivos de v57 y v58 en optimizaciones funcionales integradas, además de recuperar espacio binario realmente reutilizable para reducir trampolines.

## 1. Prioridad máxima: integración privada de PrepareWrite

Retoma las dos alternativas:

- zero23: 529 bytes, aproximadamente 51 ciclos ahorrados.
- ENTER20: 529 bytes, aproximadamente 63 ciclos ahorrados.

Aprovecha las evidencias existentes:

- 60 casos del helper completo dentro de NT4.
- Pruebas de recuperación mediante SEH y RtlUnwind originales.
- 424 eventos de depuración CPL0.
- Pruebas anteriores CPL3.
- Perfiles de 201.497 y 201.535 entradas.
- Manifiestos PE exactos.
- Mediciones PIT aceptadas.

No repitas estos bancos sin una obligación técnica nueva.

Cierra los contratos pendientes de despliegue, propiedad, referencias, consumidores necesarios y recuperación.

Conserva los negativos relacionados con los límites SS y RF, distinguiendo sus dominios de aplicación.

Si zero23 satisface primero sus condiciones de admisión, prepara una variante privada y reversible sin esperar innecesariamente a ENTER20.

Mantén ENTER20 como alternativa de mayor rendimiento.

No sumes sus ahorros porque son mutuamente excluyentes.

## 2. Integración de las mejoras de XADD

Retoma las alternativas ya medidas:

- Preparación de dirección: aproximadamente dos ciclos ahorrados.
- Preparación de dirección y selección booleana de FLAGS: aproximadamente tres ciclos ahorrados.
- Compactación del cuerpo de 87 a 83 bytes.

Conserva las 768 muestras PIT de ambas alternativas, los 60 casos funcionales completos y los 952 eventos de depuración.

Continúa cerrando sus obligaciones de integración y compatibilidad.

Prioriza las rutas realmente seleccionadas en el Am386.

Mantén las garantías originales de atomicidad, memoria, sincronización, permisos, FLAGS, interrupciones y recuperación.

No sumes el ahorro de dos ciclos al de tres, porque la segunda medición ya incluye la combinación.

Si los contratos están satisfechos, valida una variante privada mediante regresiones funcionales de NT4.

## 3. Recuperación de espacio para reducir trampolines

Mantén explícitamente mi prioridad de reutilizar espacio recuperado dentro de los propios archivos PE del modo kernel y los controladores.

El catálogo actual contiene:

- 231 sitios investigados.
- 184.957 entradas observadas.
- 1.608 bytes potenciales de compactación de preparación de direcciones.
- 924 bytes potenciales de compactación de FLAGS.
- 2.532 bytes potenciales en total.

No consideres esos bytes como espacio libre certificado hasta demostrar su disponibilidad real.

Clasifica las oportunidades por módulo, distribución, referencias, tamaño, frecuencia, rendimiento y garantías funcionales.

Investiga qué compactaciones permitirían reducir la necesidad de trampolines mediante la reorganización legítima del código existente, preservando íntegramente sus contratos.

Mi objetivo no es necesariamente reducir el tamaño final de los archivos, sino aprovechar el espacio disponible para disminuir la sobrecarga de compatibilidad del 386.

Mantén separados:

- Bytes de codificación eliminados.
- Espacio contiguo recuperable.
- Espacio PE certificado.
- Espacio efectivamente reutilizado.
- Trampolines realmente retirados.
- Ciclos medidos.

No atribuyas ahorro de rendimiento a una compactación que todavía no se haya utilizado.

## 4. Priorizar los diez llamadores más frecuentes

Aprovecha la clasificación de las 201.535 entradas de la cohorte sellada:

- XADD: 103.370.
- CMPXCHG: 81.587.
- Adaptador CAS compartido: 16.578.

Los diez llamadores más frecuentes concentran el 88,5365 % de las entradas observadas.

Utiliza esta información para priorizar las investigaciones con mayor beneficio acumulado potencial.

Conserva la separación entre entradas observadas, operaciones completadas y llamadas públicas.

No atribuyas actividad a los prefijos de comprobación de CPU que las rutas residentes omiten.

Investiga primero las oportunidades respaldadas por frecuencias reales, en lugar de distribuir el esfuerzo uniformemente entre todos los sitios.

## 5. CompareExchange64, AddLargeInteger y PFN

Retoma las alternativas existentes:

- CompareExchange64: 50 a 47 bytes, ahorro temporal mediano de cero ciclos.
- AddLargeInteger: 49 a 43 bytes y alternativa de tamaño exacto.
- PFN: 346 a 340 bytes y alternativa del mismo tamaño.

Conserva las mediciones positivas anteriores y el resultado temporal nulo de CompareExchange64.

Investiga el valor potencial de sus compactaciones para la estrategia de recuperación de espacio.

Retoma también la disposición alternativa de 87 bytes con una isla aislada de cuatro bytes preparada al cierre anterior.

Esta última todavía no ha pasado su calificación ni PIT. No la presentes como una optimización aceptada.

Mantén el resultado UNKNOWN de la consulta monolítica PFN y los contraejemplos anteriores.

## 6. Continuar la investigación de MDL

Aprovecha el nuevo observador, que obtuvo:

- 76.335 eventos.
- 645 generaciones con identidad válida.
- 517 liberaciones correlacionadas.
- 128 generaciones todavía sin correlación completa.

Sobre la misma traza, el parser anterior identificaba 440 generaciones y 403 liberaciones.

Continúa investigando las limitaciones de identidad y seguimiento de propietarios.

Distingue las 101 observaciones rechazadas por identidad de nacimiento del propietario y las 27 con PID APC cero.

Conserva las obligaciones de propiedad, vida útil, residencia, referencias, lookaside, pool, reutilización y liberación.

No interpretes las 128 generaciones pendientes como fugas demostradas.

No leas memoria después de su liberación para completar artificialmente una correlación.

Investiga oportunidades de rendimiento únicamente cuando se conserven los contratos originales de gestión de memoria.

## 7. Mantener el criterio funcional Performance-R53

La prioridad del usuario es conservar:

- Resultados aritméticos.
- FLAGS exigidas.
- Registros requeridos.
- Atomicidad.
- Sincronización.
- Interrupciones.
- Memoria y pila.
- Permisos.
- Recuperación.
- Funcionamiento correcto de la depuración.

No exijas identidad absoluta de pasos de depuración, EIP intermedios o representación temporal de registros.

Conserva como evidencia las pruebas exitosas de zero23, ENTER20 y XADD con diferentes cantidades de pasos.

Las diferencias de representación no deben convertirse automáticamente en rechazos, pero tampoco en aprobaciones.

Mantén Strict intacto y conserva todas las garantías funcionales necesarias.

## 8. Continuar las optimizaciones matemáticas

Investiga oportunidades concretas mediante:

- Leyes de De Morgan.
- Equivalencias booleanas.
- Disyunción exclusiva.
- Identidades aritméticas.
- Análisis SSA.
- Vivacidad individual de registros y FLAGS.
- Optimización de LEA.
- ENTER y LEAVE.
- PUSH y POP.
- Propagación de constantes.
- Eliminación de escrituras posteriormente sobrescritas.
- Reducción de accesos redundantes a memoria.
- Compactación de instrucciones.

Aprovecha especialmente las equivalencias booleanas investigadas en v58.

Prioriza las oportunidades que produzcan ahorro temporal o contribuyan a recuperar espacio realmente aprovechable.

Conserva los contratos de los segmentos implícitos, especialmente cuando una transformación modifica el registro utilizado para direccionar memoria.

No presupongas equivalencia de segmentos sin evidencia.

## 9. Aplicar Investigación de Operaciones

Continúa utilizando programación entera, programación dinámica, CBC, análisis de sensibilidad y fronteras de Pareto.

Evalúa conjuntamente:

- Frecuencia efectiva.
- Ciclos ahorrados.
- Bytes recuperables.
- Distribución del espacio por módulo.
- Reducción potencial de trampolines.
- Coste de integración.
- Compatibilidad.
- Complejidad de validación.

No inventes frecuencias, ciclos ni coeficientes globales.

No sumes alternativas excluyentes ni contabilices dos veces el espacio recuperado.

El objetivo es maximizar el beneficio funcional y temporal bajo las restricciones reales del sistema.

## 10. Regresiones integradas de Windows NT4

Cuando exista un candidato suficientemente validado, prepara una variante privada y reversible.

Comprueba:

- Arranque.
- Explorer.
- Aplicaciones Win32.
- WM_PAINT.
- DIB.
- SetPixel.
- BitBlt.
- FAT y NTFS.
- Gestión de memoria.
- Concurrencia.
- Estabilidad.
- Persistencia.
- Reinicio.
- Apagado.

Reutiliza los bancos gráficos corregidos de v57 y los controles funcionales aceptados de v58.

Mide el rendimiento integrado mediante comparaciones reproducibles y suficientemente sensibles.

Conserva las referencias originales y la ISO v25.

No publiques una nueva distribución ni generes una ISO únicamente porque termine la sesión.

## 11. Compartir metodología con Windows 2000 y XP386

Actualiza el documento de principios arquitectónicos cuando existan hallazgos nuevos.

Prioriza metodologías relacionadas con:

- Compactación de código.
- Eliminación de operaciones redundantes.
- Recuperación de espacio.
- Reducción de trampolines.
- Equivalencias booleanas.
- Seguimiento de MDL.
- Equivalencia funcional.
- Frecuencias reales.

No transfieras automáticamente binarios, offsets, estructuras, certificados ni mediciones temporales entre sistemas.

Cada kernel debe conservar sus propios contratos.

## 12. Continuidad cuando 86Box esté ocupado

Respeta VMGuard, los coordinadores compartidos y las máquinas virtuales de los demás proyectos.

Mantén una sola WORK, una sola VM propia y un único coordinador.

Mientras el emulador esté ocupado, continúa inmediatamente con tareas independientes permitidas:

- Análisis matemático.
- Clasificación de candidatos.
- Auditoría de referencias.
- Presupuestos de espacio.
- Análisis de frecuencias.
- Revisión de contratos.
- Preparación de regresiones.
- Seguimiento de MDL.
- Documentación arquitectónica.

No interrumpas procesos ajenos ni eludas restricciones.

## 13. Control estricto del plazo de cinco horas

Registra la hora inicial y el plazo final absoluto.

En v58 se detectó el vencimiento casi una hora tarde. Evita repetir esa situación.

Comprueba periódicamente el tiempo restante, especialmente antes y después de análisis prolongados, compilaciones, consultas matemáticas y ejecuciones.

No inicies tareas cuyo presupuesto previsto exceda el tiempo disponible.

Reserva los últimos 30 minutos exclusivamente para recoger procesos propios, verificar integridad, documentar resultados y sellar el checkpoint.

Conserva los límites de almacenamiento previamente autorizados.

Actualiza AGENTS.md, CURRENT-STATE.md, NEXT-ACTIONS.md y research-queue.json.

Realiza checkpoints cada 15-30 minutos y después de resultados significativos.

Si ocurre una compactación del contexto, recupera la cola persistente y continúa dentro del plazo original.

No amplíes la autorización por iniciativa propia.

## 14. Finalización

No finalices prematuramente por completar una prueba, encontrar una optimización, recuperar bytes, cerrar un contrato o generar un informe.

Cada hito debe conducir a la siguiente tarea legítima viable dentro de la ventana autorizada.

No repitas experimentos aceptados únicamente para ocupar tiempo.

Al finalizar, genera:

- INFORME-v59-ES.md.
- NEXT-ACTIONS.md.
- PRINCIPIOS-ARQUITECTONICOS-v59-ES.md.
- Checkpoint final.
- Recibo verificable.
- Ledger de admisión actualizado.
- Inventario de espacio PE potencial y certificado.

Distingue resultados matemáticos, mediciones PIT, pruebas funcionales, optimizaciones admitidas, optimizaciones integradas, bytes efectivamente recuperados, trampolines retirados, ciclos ahorrados, rendimiento global, resultados negativos y obligaciones pendientes.

Comienza ahora desde el cierre verificado de v58 y continúa trabajando de manera autónoma, sostenida e iterativa durante las cinco horas autorizadas, dentro de los recursos y permisos disponibles.