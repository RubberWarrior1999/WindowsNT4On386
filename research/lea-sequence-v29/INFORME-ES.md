# Secuencias LEA v29 — evidencia histórica

Se separaron las demostraciones de estado final de las demostraciones en cada frontera de instrucción. El generador reconstruye coeficientes afines y enumera LEA/SIB y cadenas factorizadas, manteniendo sufijos cuando son necesarios para las banderas. No descarta registros auxiliares por una supuesta falta de uso.

Pruebas independientes: 608 contextos IMUL de 16/32 bits con CF/OF de desbordamiento, siete regresiones funcionales/de fronteras, 36 casos de TF/fallo de lectura de instrucciones/breakpoint en cuatro CPU y 384 muestras PIT de secuencias completas. El breakpoint de ejecución solo se observó en el perfil Am386 de esa prueba; no se certificó RF por repetición en este harness histórico.

El censo original cubrió 1.889 binarios y dejó tres errores de lectura LE/LX. Su cola de 160 ventanas produjo 34 alternativas en 18 ventanas. No deben extrapolarse sus recuentos a los tres binarios omitidos. El nuevo censo v31 sí cubre los 1.892 binarios, sin errores, con ventanas de 3–16 y sin exigir LEA; no sustituye retroactivamente el recuento v29 de ventanas de dos instrucciones.

Las fusiones redujeron ciclos en ejemplos medidos: dos LEA, SHL/LEA/TEST e IMUL/LEA/TEST. La codificación SIB que conservaba las fronteras no produjo una ganancia. Los valores exactos y costes completos están en `bench/results.json` y CSV; no representan rendimiento global ni ciclos físicos.

No se integró ninguna fusión bajo el criterio estricto de v29. Esa restricción por TF ya no veta la línea experimental, pero siguen siendo obligatorios la evidencia de código, las referencias, reubicaciones, memoria, flags y rentabilidad por CPU. Las propuestas reales seleccionadas se midieron adicionalmente en `../superopt-v31/real-bench/`, incluyendo una opción que no produjo mejora y permanece original.
