# Interrupciones y continuidad de NT4

## Reanudación del 2026-12-09

La primera lectura de la petición adjunta fue interrumpida explícitamente por
el usuario. No se había iniciado un experimento ni modificado una imagen.
Se releyó el archivo y se verificó el estado real: sin VM/lock propios activos.
Se comprobaron el recibo R53 y el último checkpoint; los discos coinciden y no
fue necesario restaurarlos. No se reintentó ninguna operación restringida.
La nueva ejecución diagnóstica está bajo el lock compartido y registra sólo
contadores agregados y fotogramas de prueba, conforme a CURRENT-STATE.md.

## Cierre verificable de la continuación 2026-12-09

Se recuperó el resultado de la cohorte 1B14A después de la compactación del
contexto del chat, sin reiniciar su proceso ni repetir el ensayo. Después se
midió 1B17C de forma independiente. Ambas cohortes terminaron correctamente pero
fallaron la precisión A/A. No hubo reintentos por una restricción de seguridad.
Una consulta de inventario CIM devolvió recurso no disponible y no se repitió;
el cierre se comprobó con consultas de sólo lectura a los PID propios conocidos.
No se alteraron protecciones de buffers del proveedor. Último checkpoint válido:
`performance-v54/api-second-site386-r1-compact-checkpoint.json`, reconstrucción
SHA-256 completa y CRC verificados. No queda una VM propia activa. La admisión
de sistema sigue pendiente; ver el informe del 2026-12-09 y CURRENT-STATE.md.

## Historial observado

Checkpoint de esta continuación al 2026-12-09: las cuatro cohortes nuevas han
terminado. El último delta es `performance-v54/api-second-site386-r1-compact-checkpoint.json`:
869791 bytes comprimidos, reconstrucción completa SHA-256 y CRC verificados.
No se detecta un proceso para ninguno de los cuatro PID de emuladores propios;
los locks están liberados. Ambos pilotos individuales de API fallaron precisión.
La verificación final de referencias heredadas continúa sin reiniciar ensayos.

- Los chats anteriores de NT4 terminaron con errores que indicaban marcado por
  posible riesgo de ciberseguridad, incluido un error durante compactación remota.
  Se consultó ese historial para informar del estado; no se reprodujeron esas
  operaciones ni se intentó eludir la restricción. El trabajo actual se limita a
  optimización aritmética y pruebas locales de compatibilidad de un sistema propio.
- En esta continuación, el primer intento de `DDRAW-owned-debug386-r1` no creó
  un escritorio privado: error de acceso de Windows 5 dentro del sandbox.
  `reports/run/result.json` preserva `started: false`; no produjo mediciones Windows.
  Se solicitó la escalación específica y la ejecución autorizada quedó registrada
  por separado como `DDRAW-owned-debug386-r2`. No fue una denegación de auto-review.
- Al retomar con la consulta «en cual aprte estabas», se comprobó que no quedaban
  procesos 86Box/Python ni lock propios. El ensayo siguiente estaba compilado,
  todavía sin ejecutar. Se continuó desde los deltas verificados y se ejecutó
  `DDRAW-function-debug386-r1`; no se duplicó una VM activa.

## Checkpoint válido más reciente al iniciar la medición actual

`performance-v53/DDRAW-function-debug386-r1-compact-checkpoint.json` y el delta
que referencia. Reconstrucción completa SHA-256 y CRC ZIP verificados.
Resultados funcionales: `DDRAW-function-debug386-r1-analysis.json`.
Prueba nueva: `DDRAW-extra-1B14A-proof.json` y consulta SMT referenciada.

## Reanudación

Leer CURRENT-STATE.md y el resultado más reciente. Comprobar el lock y su proceso
antes de iniciar trabajo. No reiniciar ni detener ensayos de otros chats. No
repetir pruebas aceptadas sin una obligación nueva identificada. Una ejecución
inconclusa conserva su estado y no cuenta como éxito ni se reanuda a ciegas.

## Coordinación del 2026-12-08

Se encontraron aportes del otro chat «Revisar parche de Windows NT 4.0» sobre esta
misma carpeta: analizador temporal, documentación, límite actualizado a 15 GB y
un ensayo de concurrencia preparado. Su historial confirma la autorización del
usuario para los 15 GB y un posterior error de sistema en ese chat. Se revisaron
los procesos y el lock; no se duplicó la VM ni se detuvo otro proceso.

Se conservó ese trabajo. Se corrigió únicamente el índice de dirección del evento
kind-20 del analizador y se publicaron sus resultados bajo un nombre temporal
separado para respetar el análisis funcional ya publicado e inmutable. Los errores
del analizador no se contaron como fallos del candidato ni provocaron repetir las
ejecuciones. Los journals originales permiten auditar la corrección.

Los últimos checkpoints nuevos verificados son los de `DDRAW-function-timing386-r1`,
`DDRAW-function-timing386-r2` y `DDRAW-concurrency386-r1`. La campaña temporal piloto
falló sus criterios y se conserva íntegra. La nueva campaña de precisión es una
investigación independiente, predeclarada antes de medir, que no cambia los
contratos de compatibilidad ni borra resultados desfavorables.

## Último estado cerrado

La campaña de precisión terminó en dos arranques y pasó su criterio principal
en ambos. Los cuatro journals temporales, incluido el piloto que falló, se
conservan. El último estado de discos está en
`DDRAW-function-precision386-r2-compact-checkpoint.json`, con reconstrucción
SHA-256 completa y CRC verificados (delta de 865126 bytes). No queda una VM propia
activa. La comprobación final de referencias heredadas y el recibo de evidencia
de esta continuación no equivalen a una admisión o instalación de sistema.
