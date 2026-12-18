# WindowsNT4On386

Investigación experimental de compatibilidad y optimización de Windows NT 4.0 para Intel 80386. Incluye fuentes, auditorías de instrucciones, modelos matemáticos, diseños de bancos y resultados conservados del laboratorio.

La edición pública se centra en el 386. Se excluyeron las comparativas medidas de otras generaciones de CPU y los informes que las mezclaban con resultados del 386. Los originales siguen en el laboratorio privado. Los archivos conservados mantienen sus bytes y SHA-256 originales. Las referencias de ISA necesarias para explicar instrucciones incompatibles con el 386 conservan su significado técnico.

Empezar por [el relevo de ingeniería](HANDOFF.md), [el estudio de modo usuario](USERMODE.md), [los resultados](RESULTS.md) y [el protocolo de bancos](BENCHMARKS.md). El catálogo relaciona cada texto con su ubicación directa o su paquete comprimido.

Ejecutar `python tools/verify_snapshot.py` para comprobar la publicación. Las fuentes históricas conservan plazos, rutas y dependencias de su sesión. La recuperación de una VM completa requiere los medios y checkpoints privados descritos en [la guía de reproducción](REPRODUCTION.md).
