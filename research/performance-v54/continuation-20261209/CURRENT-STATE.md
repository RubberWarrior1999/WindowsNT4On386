# NT4 Performance v53 / continuación v54 — estado actual

Actualizado: 2026-12-09. Límite de crecimiento autorizado: **15 GB decimales**.
Se mantiene una reserva de 25 GB y se suspenden imágenes/capturas extensas por
debajo de 35 GB libres. Una sola VM privada; discos históricos y evidencias intactos.
Se leyeron las instrucciones globales de `C:\Users\user\.codex\AGENTS.md`.

## Continuación activa del 2026-12-09

Se leyó la nueva petición adjunta y el AGENTS.md vigente. El recibo R53 de 412
artefactos y el último delta de discos se verificaron por hashes, CRC y
reconstrucción completa; los discos de trabajo ya coinciden con el checkpoint,
por lo que no se restauraron ni copiaron de nuevo. No se repitieron las pruebas
aritméticas, funcionales o temporales aceptadas.

Los artefactos nuevos se guardan en `performance-v54`. El contrato sigue siendo
Performance-R53, sin modificar Strict ni la ISO v25. Terminaron cuatro cohortes:
`native-contract-profile386-r1`, `native-caller-binding386-r1` y
`api-one-site386-r1` y `api-second-site386-r1`. Sus deltas compactos tienen
reconstrucción SHA-256 completa y CRC verificados. DDRAW.DLL sigue canónico.
Ambos ensayos individuales terminaron con 384 muestras correctas por sitio y
fallaron la precisión A/A. No queda una VM propia activa: PID propios ausentes,
locks liberados. Último checkpoint: `api-second-site386-r1-compact-checkpoint.json`.
Terminó la verificación final de referencias heredadas, del recibo R53 y de la ISO v25.
No hay una variante de sistema admitida ni integrada.

El perfil nativo verificó píxeles y padding en 24 Blt; ocho operaciones con clave
de destino devolvieron DDERR_NOCOLORKEYHW. La conversión 32→24 devolvió E_NOTIMPL.
La presentación no quedó verificada: 0/221 píxeles coincidentes, pese a BitBlt TRUE.
Los 16 contadores registraron 36 instrucciones retiradas. Se seleccionaron sólo
tres ventanas adicionales: 1B1B4 (8), 1B1C9 (8), 1B2A5 (2); sin ahorro certificado.

Ocho observaciones enlazaron los sitios prioritarios con buffers, cabeceras y
llamadores reales de Blt, manteniendo una referencia propia a la superficie.
La copia HEL identificada copia una tabla de callbacks de datos, no instrucciones.
Siguen abiertos los escritores completos de callbacks y consumidores necesarios.
La revisión acotada nueva cerró el sufijo de ambos sitios y su único ayudante:
193 instrucciones sin llamadas ni saltos indirectos. No demuestra ausencia global
de alias de código ni cierra consumidores ajenos a ese sufijo.
Las aplicaciones sólo accedieron a píxeles dentro de Lock/Unlock; no se alteraron
protecciones de buffers del proveedor ni se extendió el préstamo tras Unlock.

El ensayo COW individual de 1B14A produjo 384 muestras de la API pública, con 1B17C
original y todos los píxeles/padding correctos. NO pasó el criterio predeclarado:
N=1024, mediana A−B 19,8557 ciclos, bootstrap95 [14,1592;132,7693], A/A absoluto
p95 3639,2152 ciclos. El ruido supera el efecto y no hay ahorro API confirmado.
Se conservan los extremos y no se repetirá para buscar una confirmación positiva.
No equivale a admisión ni integración de sistema. El ahorro combinado histórico
de 35,6876/36,2651 ciclos del componente interno permanece separado e intacto.

La exclusión compartida `performance-v53/active-vm.lock` se adquiere antes de
preparar discos; no lanzar otro NT4 ni editar el juego de trabajo mientras exista.
La medición de frecuencia es diagnóstica, no temporal. Puede seleccionar como
máximo tres candidatos adicionales, sin atribuir los 36 ciclos a cada sitio.
Ver `performance-v54/resume-verification.json` y `native-profile-r2-predeclared.json`.

Prioridad de admisión: 0x1B14A y 0x1B17C, individualmente. Siguen por cerrar la
composición con el proveedor y los consumidores necesarios de código dentro de
un dominio explícito. Una relación local o un censo de punteros no equivale a
esa admisión. La integración y estabilidad de una imagen optimizada son etapas condicionales.
Street Chaves en NT4 no es objetivo; se conserva la evidencia de IDirectDraw4.

El segundo sitio produjo mediana A−B 16.0826 ciclos en
N=1024, A/A p95 368.1235; no hay ahorro API confirmado para ninguno.
Informe nuevo: `performance-v54/INFORME-CONTINUACION-DDRAW-20261209-ES.md`.
La primera admisión/integración sigue pendiente por los consumidores, callbacks
y recuperación nativa que constan en las evaluaciones individuales r2.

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
