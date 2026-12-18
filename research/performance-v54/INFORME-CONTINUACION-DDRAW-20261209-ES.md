# NT4 Performance-R53 — continuación DDRAW, 2026-12-09

**No se admitió ni integró un parche de sistema.** Se cerraron obligaciones
acotadas de argumentos nativos y consumidores del sufijo; los dos ensayos
individuales de API conservaron píxeles/padding pero fallaron la precisión A/A.
Los consumidores necesarios todavía desconocidos bloquean la admisión bajo el
contrato vigente. Strict, ISO v25 y DDRAW.DLL canónico siguen intactos.

## 1. Obligaciones cerradas de 0x1B14A y 0x1B17C

Se reutilizaron las pruebas de ocho GPR/seis flags, depuración, fallos de memoria
propia, 432 Blt, 993.600 bytes y concurrencia; no se repitieron. Ocho observaciones
nuevas enlazaron ambos sitios con cabeceras DIB de 24 bits, buffers y cadena real
de Blt para 17×13 y 41×17. Se mantuvo una referencia a la superficie. La igualdad
numérica con un puntero de Lock anterior no extiende su préstamo tras Unlock.

La copia HEL de inicialización identificada mueve 64 bytes de datos de callbacks,
no una plantilla de instrucciones. El sufijo desde cada sitio tiene sólo una
llamada, al ayudante 0x1CB4E; sus 193 instrucciones no contienen llamadas ni saltos
indirectos. Sus accesos explícitos usan pila o registros de píxeles. Las ventanas
no se solapan con reubicaciones ni exportaciones. Esto no demuestra ausencia de
alias de código para argumentos arbitrarios ni cierra todos los consumidores.

## 2. Admisión individual

Ambos: **NOT_ADMITTED**. Faltan clasificar todos los consumidores necesarios del
dominio de despliegue, cerrar inicialización/actualización y alias de las tablas
mutables de callbacks, y completar el dominio de recuperación del proveedor.
Además, el beneficio individual de API no quedó certificado. Ver
`individual-admission-1b14a-r2.json` y `individual-admission-1b17c-r2.json`.
No se reclasificó un consumidor necesario como mero lector intencional.

## 3. Integración experimental

Ninguna sustitución de DLL del sistema ni nueva ISO. Cada prueba temporal cambió
sólo tres bytes en la copia privada del proceso y mantuvo el otro sitio original;
restauró los bytes al terminar. Esta evaluación COW no es integración de sistema.
El archivo de disco conserva SHA-256 `3cf115b2a71ef27eee91c0d8cee1407d240a26b0494cd07c2fcedcf75059d1e5`.

## 4. Rendimiento de la API pública

768 muestras nuevas: 384 por sitio, en arranques separados. Dominio: Blt nativo
emulation-only, superficie de sistema 24 bpp de 17×13, copia solapada de 14×10,
prioridad HIGH/HIGHEST, bloques 64 y 1024; AA-original, AA-candidato, ABBA y BAAB.
Lock/Unlock, preparación y oráculo quedaron fuera del intervalo. Sin breakpoints
de frecuencia. Todos los HRESULT, píxeles y padding de estas muestras pasaron.

Caso primario N=1024; unidades: ciclos del modelo Am386DX-40 por llamada:

| Sitio individual | Mediana A−B | Bootstrap95 | A/A absoluto p95 | Grupos positivos | Pasa |
|---|---:|---|---:|---:|---|
| 0x1B14A | 19.8557 | [14.1592, 132.7693] | 3639.2152 | 93.75% | No |
| 0x1B17C | 16.0826 | [-137.9583, 26.8780] | 368.1235 | 68.75% | No |

El criterio predeclarado exige A/A p95 menor que la mitad de la mediana A−B,
además de mediana y límite inferior mayores de un ciclo y al menos 90% de grupos
positivos. **No hay ahorro confirmado de API**. No se descartaron extremos ni
se cambió el criterio para aprobar. No se inició un segundo arranque confirmatorio
de una cohorte que había fallado. N=64 se conserva como caso secundario.
La captura fue la funcional periódica existente; no se la presenta como captura
silenciosa ni se ha demostrado que sea la causa de la dispersión temporal.

El ahorro histórico combinado de 35,6876 y 36,2651 ciclos permanece válido sólo
para su componente: raster propio 4×4, solapamiento de un píxel, bloques de 16.384,
768 muestras aceptadas, HIGH/HIGHEST. Las 1.152 muestras piloto fallidas también
se conservan. Ese resultado no se atribuye a cada sitio ni a la API completa.

## 5. Frecuencia de las otras 14 ventanas

Contadores de instrucciones retiradas, no tiempos. Cuatro tamaños (17×13, 41×17,
65×21, 97×49), solapamientos en varias direcciones, claves de color, relleno,
conversión y presentación. Se retuvieron los casos no soportados.

| RVA | Ejecuciones retiradas |
|---|---:|
| 0x1B1B4 | 8 |
| 0x1B1C9 | 8 |
| 0x1B216 | 0 |
| 0x1B2A5 | 2 |
| 0x1B30A | 2 |
| 0x1B369 | 0 |
| 0x1B40A | 0 |
| 0x1B471 | 0 |
| 0x1B4D5 | 0 |
| 0x1B563 | 0 |
| 0x1B5CB | 0 |
| 0x1B62D | 0 |
| 0x1B6EF | 0 |
| 0x1B6FB | 0 |

Los sitios prioritarios registraron ocho cada uno; total conjunto de los 16:
36. Un cero es propio de esta carga, no una prueba de inalcanzabilidad. No se
generaron trazas por instrucción extensas ni se exploraron nuevas ventanas.

## 6. Candidatos adicionales rentables

Ninguno tiene rentabilidad individual demostrada. Se seleccionaron como máximo
tres: 0x1B1B4 (8), 0x1B1C9 (8) y 0x1B2A5 (2), todos con relación aritmética local
previa y sustitución de longitud exacta sin nuevos accesos de datos/pila en su
ventana. 0x1B30A empató con dos ejecuciones y quedó fuera de la selección.
La frecuencia sirve para priorizar; no permite sumar ahorros ni integrar.

## 7. Contratos de superficies nativas

Se observaron caps offscreen/system-memory, retención AddRef=2, liberaciones 1/0,
IsLost=S_OK, pitch positivo y acceso a píxeles únicamente entre Lock/Unlock.
Se verificaron 24 operaciones nuevas y 127,248 bytes de payload/padding.
Ocho intentos con clave de destino devolvieron DDERR_NOCOLORKEYHW (0x887600DC).
Conversión 32→24: E_NOTIMPL (0x80004001). Unlock duplicado: DDERR_NOTLOCKED
(0x88760248), sin alterar protecciones. Son resultados negativos conservados.

El contrato [Lock](https://learn.microsoft.com/en-us/previous-versions/ms785091(v=vs.85)) /
[Unlock](https://learn.microsoft.com/en-us/previous-versions/ms785098(v=vs.85))
delimita el préstamo del puntero. La referencia al objeto no sustituye ese
préstamo. [Restore](https://learn.microsoft.com/en-us/previous-versions/ms785093(v=vs.85))
recrea memoria perdida; estas pruebas no certifican pérdida/reasignación real,
reintento de fallos del proveedor ni recuperación de sus permisos.

Se preservan error 87 y DDSD_LPSURFACE ignorado. La relación aritmética sin nuevos
accesos permite una composición condicional en el sufijo común; no reemplaza la
prueba pendiente de propiedad/consumidores ni equivale a inyectar un fallo nativo.
Presentación: BitBlt=TRUE, ventana visible pero no foreground y 0/221 píxeles
coincidentes en las comprobaciones; **presentación efectiva no verificada**.
No se atribuye una causa no demostrada ni se deduce aceleración visible.

## 8. Apagado, reinicio y persistencia optimizados

No certificados: no existe una variante de sistema admitida. Los cuatro checkpoints
guardan el estado diagnóstico privado con reconstrucción SHA-256 completa y CRC.
Un delta cerrado no certifica apagado nativo, reinicio o integridad de una variante
optimizada. La campaña funcional de escritorio, almacenamiento y concurrencia
de esa variante sigue condicionada a la admisión.

## 9. Conocimientos compartidos

Metodología publicada para Windows 9x y Windows 2000 en
`C:\Users\user\Downloads\retro-lab-shared-r10\DDRAW-METHODOLOGY-20261209.json`: equivalencia/flags, conteo agregado, préstamo de buffers, oráculos,
A/A y A/B, costos por nivel y criterios individuales. Hash en
`shared-methodology-receipt.json`. No se trasladaron offsets, binarios,
certificados ni ahorros; no se iniciaron sus VMs o coordinadores.

Exploración x87: cero instrucciones en la función conservada de 732 instrucciones.
No es una medida dinámica de todas las cargas gráficas ni excluye puntos costosos
en otras funciones. GDI32/PolyTextOutW y AddRef mantienen sus contraejemplos,
ahorro histórico y rechazo incondicional separados, sin repetir sus pruebas.
Street Chaves/DirectX 6 no recibió trabajo nuevo en NT4.

## 10. Almacenamiento y continuidad

Crecimiento conservador adicional desde la reanudación: **192.17 MB**,
incluyendo reserva de 1 MB para cierre. Cota conjunta: **3.5812 GB / 15 GB**.
Espacio global libre al medir: 344.92 GB; su variación no
se atribuye íntegramente a este proyecto. Reserva 25 GB y umbral 35 GB respetados.
Se reutilizó un juego de discos, sin duplicados completos. Cuatro deltas nuevos
suman 3,489,322 bytes comprimidos.

Se volvieron a verificar los 19.483 caminos protegidos heredados y los 412 artefactos
del recibo R53, además de Strict/ISO v25. La verificación de archivos no repite
los experimentos aceptados. CURRENT-STATE e INTERRUPTIONS recogen la continuidad.
El último checkpoint de disco es `api-second-site386-r1-compact-checkpoint.json`.
Para reanudar, verificar primero el recibo de esta fecha y ese delta. El preparador
inicial `prepare_continuation_v54.py` espera el antiguo estado v53 de entrada y no
debe ejecutarse como restaurador del nuevo checkpoint. Mantener el lock compartido
`performance-v53/active-vm.lock` antes de preparar o arrancar los discos de trabajo.

## Próximo punto verificable

1. Cerrar los escritores/alias de callbacks HEL y copias por dispositivo en un
   dominio explícito, incluyendo consumidores externos necesarios. No basta contar
   referencias literales ni observar un target estable.
2. Completar la justificación de vida útil/recuperación del proveedor sin cambiar
   sus protecciones. Conservar los fallos y errores existentes como restricciones.
3. Diseñar una medición de API con una precisión demostrable frente al efecto,
   sólo si hay un cambio material de método; conservar ambos pilotos fallidos.
4. Únicamente después de la admisión: una modificación privada individual y su
   identidad, estabilidad, concurrencia, apagado nativo, reinicio y persistencia.

No se amplió el contrato para conseguir un resultado positivo. El objetivo de la
primera optimización de sistema admitida e integrada **sigue pendiente**.
