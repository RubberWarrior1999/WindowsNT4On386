# NT4 / 386 — continuación de DirectDraw, 2026-12-08

Se añadió el candidato local 0x1B14A al ya investigado 0x1B17C. Ambos sustituyen
`IMUL EAX,EAX,3` por `LEA EAX,[EAX+EAX*2]`, conservando tres bytes y las fronteras.
El candidato sigue sin admisión para sustituir la DLL del sistema o generar una ISO nueva.

## Corrección y recuperación

La prueba nueva de 0x1B14A conserva los ocho registros y seis flags finales en
una ventana sin accesos a datos/pila. Los estados intermedios de flags se tratan
como estados reales de cada versión; no se presupone igualdad de flags indefinidas.
Pasaron nueve llamadas de función, nueve breakpoints, 27 pasos y cuatro fallos
reales de memoria propia, con permisos restaurados y reintento de la misma
instrucción. Coincidieron registros, EFLAGS, metadatos de los fallos, píxeles,
padding y el resto de la asignación. La ruta anterior conserva además los 18
pasos del sitio 0x1B17C. No se certifican RF ni ediciones arbitrarias de contexto.

Se conserva el intento negativo con superficies del proveedor: la protección
falló con error 87. El ensayo de DDSD_LPSURFACE devolvió S_OK pero entregó otro
buffer al bloquearlo; se detuvo antes de proteger memoria ajena. La recuperación
sobre memoria propia no certifica esa ruta nativa de asignación de superficies.

La API pública pasó 432 Blt en tres variantes y dos hilos por
variante: superficies independientes, referencias retenidas hasta el join,
993600 bytes de píxeles/padding comprobados y cero errores.
Esto no prueba todos los interleavings ni dos propietarios simultáneos del mismo buffer.

## Rendimiento: campañas separadas

El piloto conservó sus 1152 muestras y falló su criterio. Una mediana favorable
no borró el grupo desfavorable ni los controles A/A ruidosos.

La campaña de precisión aumentó bloques y grupos, elevando únicamente la prioridad
del proceso/hilo NT4 invitado a HIGH/HIGHEST. Restauró esas prioridades al finalizar;
no cambió las del host. Reutilizó las pruebas funcionales/TF aprobadas. Sus cuatro
umbrales se fijaron antes de medir y permanecieron iguales. Se guardaron las 768
muestras de dos arranques y todos sus outliers.

| Arranque | Mediana de ahorro, ciclos/modelo/llamada | A/A absoluto p95 | Criterio principal |
|---|---:|---:|---|
| DDRAW-function-precision386-r1 | 35.6876 | 14.0804 | Sí |
| DDRAW-function-precision386-r2 | 36.2651 | 9.6925 | Sí |

El ahorro quedó confirmado para el dominio de componente predeclarado.

El dominio es una copia superpuesta de un píxel en raster propio 4×4, función
interna nativa de DDRAW, bloques de 16384 llamadas, Am386-DX40 de 86Box con
intérprete y dynarec desactivado, bajo el controlador de depuración propio y las
prioridades indicadas. La métrica es tiempo inclusivo QPC/PIT escalado a ciclos
del modelo; no son ciclos físicos ni ahorro general de la API pública o de NT4.
El caso secundario de 4096 llamadas conserva su propia decisión, incluso si falla.
El resultado de prioridad alta no convierte el piloto anterior en un éxito.

## Ampliación estática y obligaciones

En la misma función se revisaron 32 multiplicaciones por tres:
16 ventanas tienen prueba aritmética local y 16
quedaron diferidas por memoria/pila o flags. Las pruebas idénticas se reutilizaron
por bytes y hash. Sólo dos sitios tienen la validación dinámica descrita; no se
instalaron los otros catorce ni se amplió una admisión de sistema por ese análisis.

Continúan abiertas las obligaciones globales de consumidores necesarios de código,
dominio de llamadores/superficies nativas y recuperación, y la admisión individual
antes de instalar. Una integración requerirá además su comparación A/B de API,
estabilidad, apagado/reinicio nativos, persistencia y selección de CPU correspondiente.
Strict, el contrato Performance anterior y los contraejemplos de GDI permanecen.

## Evidencia y reproducción

Los archivos `*-analysis.json`, las decisiones de ambas campañas, consultas SMT,
journals originales y deltas ZIP están en esta carpeta. Cada checkpoint de discos
se reconstruyó contra su base y se comprobó por SHA-256 completo y CRC, antes de
reutilizar el único conjunto de trabajo. No se duplicaron discos completos.
Para recalcular decisiones estadísticas desde los datos guardados se usan
`combine_DDRAW_timing_v53.py` y `combine_DDRAW_precision_v53.py`; no arrancan una VM.
La auditoría local se reproduce con `audit_DDRAW_local_windows_v53.py`.

La ISO v25 conserva SHA-256 `09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606`.
La cadena heredada pasó la comprobación de preservación antes/después. El recibo
de esta continuación enumera hashes de sus artefactos; es un recibo de evidencia,
no una admisión de parche. Crecimiento conservador conjunto observado antes del
cierre: 3.3887
GB frente al límite autorizado de 15 GB. Se conservan las reservas de 25/35 GB.
