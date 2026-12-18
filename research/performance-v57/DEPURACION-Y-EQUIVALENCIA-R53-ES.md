# Diferencias de depuración y equivalencia en Performance-R53

Una secuencia más corta puede generar menos pasos y otros estados intermedios. R53 admite diferencias de representación documentadas; no exige identidad de todas las instrucciones internas. Esas diferencias por sí solas no son un rechazo funcional.

La obligación es demostrar que los consumidores necesarios ejecutan, interpretan y reanudan cada representación correctamente. Registros y FLAGS finales no bastan para deducir permisos, memoria, atomicidad, excepciones o recuperación. Se distinguen FLAGS vivas, imágenes guardadas y las banderas IF/TF/RF.

Los controles sin intervención de los bancos propios conservan los resultados finales. Los manejadores que editan datos en un evento concreto muestran que no se puede prometer equivalencia incondicional para esa política de intervención. Sus puntos no se convierten automáticamente en una correspondencia semántica válida entre algoritmos. El negativo permanece y no demuestra que toda admisión acotada R53 sea imposible.

La prueba pendiente consiste en definir fronteras y dominio verificables y cerrar los consumidores reales de NT4. No se excluye un consumidor necesario por conveniencia. El banco CPL3 propio en preparación estudia continuidad real del despacho de excepciones de NT4; sus resultados no certificarán KD/CPL0 ni NMI.

El usuario preguntó por el significado de las diferencias; no pidió modificar contratos. Performance-R53, Strict y las condiciones de admisión permanecen intactos.
