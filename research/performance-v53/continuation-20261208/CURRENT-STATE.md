# NT4 Performance v53 — estado actual

Actualizado: 2026-12-08. Límite de crecimiento autorizado: **15 GB decimales**.
Se mantiene una reserva de 25 GB y se suspenden imágenes/capturas extensas por
debajo de 35 GB libres. Una sola VM privada; discos históricos y evidencias intactos.
Se leyeron las instrucciones globales de `C:\Users\user\.codex\AGENTS.md`.

## Punto de reanudación verificado

- Perfil **Performance-R53 separado autorizado** en `performance-v53/contract-adoption.json`.
  La autorización del perfil no admite automáticamente ningún parche.
- Checkpoint `DDRAW-function-debug386-r1`: delta de 779473 bytes,
  SHA-256 `afe3418b9c1dd59181d2a532b9f3947b583502f74b62371bb09b83c9fd3fcdf3`;
  recibo con reconstrucción completa y CRC verificados. Se comprobará de nuevo
  antes de cualquier restauración.
- `DDRAW-function-debug386-r1-analysis.json`: nueve llamadas, nueve breakpoints,
  dieciocho pasos y cuatro fallos recuperados; píxeles, padding y contextos
  excepcionales equivalentes sobre memoria VirtualAlloc propia. Alcance: función
  interna; no certifica recuperación sobre buffers de superficies del proveedor.
- `DDRAW-external-debug-analysis.json`: tres pares de API con píxeles iguales,
  seis breakpoints y doce pasos sobre superficies reales. La protección del buffer
  del proveedor falló con error 87; se conserva ese resultado negativo.

## Trabajo encontrado en curso

La cohorte `DDRAW-function-timing386-r1` terminó sin errores. Su delta cerrado
de 806988 bytes quedó reconstruido y verificado antes de reutilizar el único juego
de discos `performance-v53/DDRAW-debug386-r1/vm` para
`DDRAW-function-timing386-r2`, ya terminada sin errores. Consultar el lock y su
proceso antes de iniciar cualquier VM o editar esos discos.

Esta cohorte prueba el paso a paso en RVA 1B14A y mide la **variante combinada**
1B14A + 1B17C; sus tiempos no demostrarían por sí solos el beneficio de 1B17C aislado.
La prueba aritmética adicional está en `DDRAW-extra-1B14A-proof.json`.

La primera cohorte cerró nueve breakpoints, 27 pasos y cuatro recuperaciones con
contextos exactos, píxeles y padding iguales. Se conservaron las 576 muestras.
En el caso primario, la mediana A−B fue 35.5372 ciclos/modelo/llamada, límite inferior
bootstrap95 de 20.1503 y A/A absoluto p95 de 7.5461. Sólo 7/8 grupos (87.5 %) fueron
positivos; por ello **no pasó el criterio predeclarado de al menos 90 %**, aunque
los otros tres criterios sí pasaron. El segundo arranque no borra ese resultado.

El analizador temporal heredado confundía el campo de fase de un evento kind-20
con su dirección de código. Se corrigió para leer el campo 6; no se repitió el
experimento ni se modificaron sus journals. El análisis temporal se publicó en
`DDRAW-function-timing386-r1-timing-analysis.json`, conservando separado el análisis
funcional previo. El recibo `DDRAW-analysis-parser-correction.json` documenta la
corrección y los eventos originales permiten comprobarla.

La segunda cohorte cerró otras 576 muestras. Su caso primario dio mediana
35.8237 ciclos y 8/8 grupos positivos; el A/A absoluto
p95 fue 130.7559 ciclos, por encima de la mitad del ahorro. También falló su
criterio de precisión. `DDRAW-two-boot-timing-decision.json` conserva ambas cohortes
y 1152 muestras: **la campaña piloto no confirmó ahorro bajo su protocolo**.

El otro chat dejó preparado `DDRAW-concurrency-lab-r1`. Ya se ejecutó como
`DDRAW-concurrency386-r1`: pasaron 432 Blt de API pública, tres variantes, dos hilos,
seis superficies independientes por variante, todos sus píxeles y padding,
retenciones de referencia y joins anteriores a Release. No se probaron todos los
interleavings ni el acceso simultáneo de dos propietarios a una misma superficie.
Su checkpoint de 839644 bytes quedó reconstruido y verificado.

## Campaña de precisión actual

Las cohortes **`DDRAW-function-precision386-r1`** y
**`DDRAW-function-precision386-r2`** terminaron sobre el mismo único juego de
discos privado, guardando su delta antes de cada reutilización. Protocolo independiente:
`DDRAW-function-precision-predeclared.json`. El piloto fallido se conserva íntegro.
Se aumentaron bloques a 4096 y 16384 llamadas y grupos a ocho por orden, con el
caso primario fijado en 16384 antes de mirar sus resultados. Se eleva solamente
la prioridad del proceso/hilo invitado a HIGH/HIGHEST, restaurándola al terminar;
la prioridad del host no cambia. Los cuatro umbrales de aceptación se conservan.
Se requieren dos arranques independientes, 384 muestras cada uno, sin excluir
outliers. Se reutilizan las pruebas funcionales, TF y recuperación ya aprobadas;
no se repiten sólo por este cambio de método temporal.

El primer arranque de precisión cerró sus 384 muestras y pasó el caso principal
de 16384 llamadas: mediana 35.6876 ciclos, 15/16 grupos positivos y A/A absoluto
p95 de 14.0804 ciclos. El caso secundario de 4096 no pasó su control A/A y también
se conserva. El segundo cerró otras 384 muestras: mediana principal 36.2651
ciclos, 16/16 grupos positivos y A/A absoluto p95 de 9.6925. Ambos arranques
pasaron los cuatro criterios del caso principal. La mejora queda confirmada
únicamente para el dominio de componente y prioridad descrito por el protocolo.

Último checkpoint de discos:
`DDRAW-function-precision386-r2-compact-checkpoint.json` (delta de 865126 bytes).
Los resultados completos de cada cohorte se analizaron y guardaron antes de volver
a reutilizar esos discos. No queda una VM propia activa.

Mientras se esperaba se auditó sólo la misma función, sin ampliar una imagen:
32 multiplicaciones por tres, 16 ventanas con equivalencia aritmética local y
16 diferidas. Se reutilizó el certificado anterior cuando los bytes coincidían
y se resolvieron únicamente consultas nuevas. Las catorce ventanas adicionales
a las dos probadas siguen sin cobertura dinámica, admisión o instalación.

## Cola de cierre y condición de integración

1. Conservar las dos campañas temporales y todos sus outliers; la precisión bajo
   prioridad alta no cambia el resultado fallido del piloto.
2. Conservar los certificados de depuración y aritmética local y mantener separado
   el resultado del componente de un futuro resultado temporal de API completa.
3. Cerrar propiedad/vida útil, sincronización/concurrencia y consumidores necesarios
   en un dominio de admisión explícito. Un UNKNOWN dentro del dominio bloquea admisión.
4. Emitir decisión de admisión por variante, con sus evidencias y obligaciones abiertas.
5. Sólo si queda admitida una variante: integrar una optimización en la copia privada,
   verificar diferencias PE/bytes cargados, A/B de API y estabilidad, apagado/reinicio
   nativos y persistencia. No crear ISO ni tocar discos maestros.

**Estado: no hay parche DDRAW admitido o integrado; no se afirma mejora de NT4.**

## Cierre verificado de la continuación del 2026-12-08

Ambos arranques de precisión terminaron y se analizaron. El ahorro quedó confirmado para el dominio de componente predeclarado.
La concurrencia de API pasó 432 Blt. Quedaron 16 ventanas con prueba aritmética
local (dos con validación dinámica) y 16 diferidas. El piloto fallido se conserva.
No hay nueva admisión o instalación de sistema, ni una ISO promovida.

Último checkpoint: `DDRAW-function-precision386-r2-compact-checkpoint.json`.
Estado de ejecución: no queda una VM propia activa; consultar siempre el lock y
su proceso antes de reanudar. Informe: `performance-v53/INFORME-CONTINUACION-DDRAW-20261208-ES.md`.
Recibo: `performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json`. Próximo trabajo: contratos de consumidores
y llamadores para los dos sitios; luego las catorce ventanas estáticas pendientes,
sin saltar sus obligaciones de datos, flags, depuración y recuperación.
