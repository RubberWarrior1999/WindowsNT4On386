# NT4 Performance v51 — informe de cierre

Inicio: **2026-12-06 08:32:47 America/Caracas**. Redacción de cierre: **2026-12-06T14:23:31-04:00**.
Los recibos de sellado posteriores fijan la terminación de la verificación. Tiempo
de sesión y tiempo de CPU son magnitudes distintas. Esta tanda se prolongó hasta
el cierre de sus pruebas; no se presenta como seis horas de un Windows optimizado.

**Resultado:** ahorro grande de AddRef confirmado en el modelo, pero su variante
incondicional no admitida; candidato GDI concreto con relación normal y pruebas
funcionales/fallos/depuración positivas, pendiente de observadores y referencias.
**Cero sitios nuevos admitidos al sistema y cero cambios de optimización integrados.**

## 1. ¿Se confirmó el ahorro de aproximadamente 1.257 ciclos?

Sí, para el componente privado equivalente a la ventana AddRef, en **Am386DX40
emulado**: 3.072 muestras nuevas, dos arranques, misma dirección y caller,
ABBA/BAAB y controles A/A. Preparación de los tres discos comparada por hash.
Los diarios de ambos arranques son idénticos; todos los outliers se conservaron.

| Iteraciones | Mediana A−B, ciclos/modelo/llamada | IC empírico95% mediana | A/A absoluto p95 | Dominio |
|---:|---:|---:|---:|---|
| 64 | 1255.047 | 1255.047–1255.309 | 15.151 | secundario |
| 256 | 1258.681 | 1257.143–1260.940 | 449.075 | secundario |
| 1024 | 1258.559 | 1258.534–1258.927 | 4.862 | principal |
| 4096 | 1260.273 | 1258.878–1262.696 | 33.249 | principal |

Tabla del primer arranque, reproducido en el segundo. La guardia se declaró antes
de los datos: en N1024/N4096, mediana y límite inferior ≥500, ≥90% contrastes
positivos y A/A p95 < mitad de la mediana. Pasó en ambos. El bootstrap es empírico,
no una prueba de independencia del scheduler. No se restaron supuestos IRQ/DPC.
No es una medición en silicio ni una mejora del Shell instalado. El filtro de un
ciclo para diferencias pequeñas sigue intacto. [Datos](AddRef-controlled-timing.json).

## 2. ¿Quedó certificado AddRef?

**No. Se rechaza la admisión de la sustitución incondicional de siete bytes.**
La prueba de guarda terminó con el mismo contador/retorno, pero expuso EAX, ESP
y clasificación read/write distintos. ESP relativo al fixture: −20 original,
−12 nativo. Es un **fixture de memoria controlado, no un objeto SHELL real**.
La decisión combina esa divergencia con la falta de una exclusión demostrada de
guardas/fallos durante toda la vida de los objetos reales; no afirma haber causado
ese fallo en el heap real de SHELL32. Hay 5/8 casos completos; la rama original
readonly terminó el diagnóstico con C000001D, sin bugcheck. No se rellenaron los
casos faltantes. [Decisión](AddRef-admission-decision.json).

Sí avanzó la evidencia de objetos reales: 72 BindToObject legítimos, 167
asignaciones,165 liberaciones,145 reusos de dirección y512 AddRef concurrentes
con referencias propias y anchor. Los72 objetos enlazados llegaron a Release0;
otros dos objetos seguían vivos al capturar. Se comprobaron heap, extensión del
objeto y disjunción con la asignación de pila para esos casos. Son pruebas de la
implementación de referencia y sus premisas, no una certificación global del
parche nativo. [Ciclo real](SHELL-real-lifecycle-analysis.json).

## 3. ¿Qué obligaciones siguen abiertas?

AddRef: cerrar exclusión de fallos/protecciones a través de generaciones y épocas
de mapeo, o recuperación equivalente sin cambiar SEH/debug general. Una recarga
posterior más flags no recupera en general el retorno propio del RMW entre otros
titulares: se conservan el SAT y la imposibilidad acotada de esa proyección.

GDI: entradas indirectas/interiores, lecturas/copias de código y consumidores de
código generado; aliasación de datos con los bytes cambiados; alcance de
observadores asíncronos y recuperación de fetch/protección/mapeo. La composición
normal supone datos iguales fuera del código modificado; no demuestra por sí sola
que un caller nunca use esos bytes como datos. Ceros de perfiles o referencias
literales no cierran esos contratos. [Matriz final](admission-matrix.json).

## 4. ¿Qué pasó con otros consumidores nativos?

Se conservaron los17 existentes y se seleccionaron exactamente3: RPCRT4 RVA1111,
JET500 RVA1001B y OLE32 RVA2113C. Pasaron demostraciones normales del RMW y replay
de muerte de EAX/CF en los sucesores decodificados, sin suponer volatilidad ABI.
Siguen Pending: vida/lock de crédito RPC, estructura JET+18 y referencia/canal
OLE+78, recuperación excepcional y consumidores de código. Cero entradas en el
nuevo workload no demuestra inalcanzabilidad. No se abrió otro catálogo masivo.
[Tres contratos](three-native-contract-decisions.json).

## 5. ¿Se consiguió un candidato aritmético independiente?

**GDI32 PolyTextOutW**, entrada16D05, ventana16D32..16D3D:

```
original: 8bc76bc0288bd603c63bf0
nuevo:    8d04bf8bd68d44c6003bf0
```

Son11 bytes en ambos casos. Modelo propio pequeño: dominio SAT, equivalencia
UNSAT de8 GPR y6 flags para todos los valores32bit, escala alterada SAT y control
de CMP invertida que conserva GPR pero cambia flags SAT. Caché por contenido
publicada tras los controles, fórmulas preservadas y30 fórmulas reproducidas
frescas. La semántica sigue el manual Intel80386:
[LEA](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LEA.htm),
[IMUL](https://www.scs.stanford.edu/05au-cs240c/lab/i386/IMUL.htm),
[CMP](https://www.scs.stanford.edu/05au-cs240c/lab/i386/CMP.htm).

La función fuente tiene93 instrucciones alcanzables y un ingreso normal a la
ventana. El sucesor común conserva registros/flags y datos ordinarios; no hay
accesos a pila o datos dentro de la ventana. No hubo export/literal/HIGHLOW/branch
directo resuelto al interior; el barrido no cierra los845 calls/jumps calculados
(incluye IAT) ni todos los lectores. **Relación normal local admitida; sistema
Pending**. [Decisión GDI](GDI-admission-decision.json).

## 6. ¿Se integró algún cambio?

No se reemplazó GDI32/SHELL32 canónico con una nueva optimización, no se generó
ISO definitiva y no se cambió SEH/debug general. Los ensayos GDI alternaron bytes
en un único alias privado de proceso, explícitamente distinto del módulo canónico.
Se reutilizó la configuración privada S3 y se instalaron diagnósticos y el juego
en discos propios. Esas preparaciones no son una integración del optimizador.

Al no haber candidato admitido al sistema, no se ejecutó ni se afirma una campaña
de una hora de Windows modificado, apagado/reinicio/persistencia de ese parche.

## 7. ¿Qué mejora funcional y temporal quedó demostrada?

GDI pasó8 pares normales a misma dirección/caller, con retorno, LastError y bytes
de píxeles iguales. En4 pares NOACCESS/guard-retry/readonly/HDC inválido coinciden
los14 campos de contexto registrados cuando hay excepción. La guarda y NOACCESS
fallan en16D3F, después de la ventana, con EAX y ESP iguales.

La depuración de la **función real del alias** pasó8 llamadas,8 breakpoints y36
pasos con GPR/flags verificados por el modelo independiente. El primer fixture
no rearmaba TF, que NT4 entregó desactivado; sus8 errores y la interrupción posterior
del original con HDC0 se conservan y están corregidos en el erratum. Rearmar TF se
hizo sólo en el diagnóstico. Es evidencia funcional en el emulador, no conformidad
arquitectónica completa ni certificado de hardware. No hay nueva ganancia temporal
calificada del API GDI completo ni porcentaje de aceleración global de NT4.

## 8. ¿Qué aportaron DirectDraw, IME y aplicaciones antiguas?

DirectDraw: **216 blits correctos**,8/16/24/32bpp, tamaños/pitches distintos,
self-copy solapada, clipper, colorfill y copia completa. El guest comparó bytes de
píxeles dentro/fuera de los rectángulos y el host confirmó por filas los hashes de
**164.376 píxeles**. Se conservaron superficies/operaciones no soportadas. Repaint
se invocó16 veces; presentación en pantalla y FPS no se midieron.

Perfil de arranque+workload: GDI64, COMCTL0, **DDRAW1B17C12**, COMDLG0 y los tres
nativos0. DDRAW dejó de estar frío, con3 operandos y12 productos correctos. No es
una diferencia causal aislada por llamada. [Perfil](DD-IME386-r1-combined-profile-analysis.json).

IME: ComboBoxEx/edit e IMM existen, pero ImmCreateContext devolvió0/error120.
El proveedor instalado confirma estáticamente que ImmGetContext, creación,
asociación y composición son stubs incondicionales SetLastError120/retorno0. Esto
es específico de esta imagen, no de todas las ediciones NT4, ni un certificado de
inalcanzabilidad global de COMCTL. No se instaló IME ni se forzó una rama.

Street Chaves original: el intento386 alcanzó222/355 archivos y terminó incompleto
durante preparación. En486 se verificaron los355 hashes (50.116.403 bytes), el EXE
se creó y su proceso generó el diálogo **“Necessary since DirectX 6.”**. No hubo
entrada de teclas al diálogo excluido, ni juego confirmado. Las capturas primarias
revisadas muestran el escritorio de logon. No se aisló el HRESULT/API exacto a
partir del mensaje; el análisis ASCII tampoco localizó la cadena en el EXE.
Se preserva esa limitación y el contexto prelogon. No se descargó DirectX ni se
parcheó el ejecutable o su comprobación. La receta386 con instalación verificada
quedó preparada y **no ejecutada**; no se traslada el resultado486 a386.
[Evidencia del programa](StreetChaves486-r1-compatibility-analysis.json).

## 9. ¿Qué se resolvió sobre ruido y RF?

Se ligaron bytes de **este NT4** a RAM nueva: publica CurrentThread en42F5B/43067
antes de cargar ESP nuevo en431B2. PCR Self y campos se derivaron localmente;
no se importaron offsets XP. La primera búsqueda directa dio0 porque el store usa
EBX derivado del PCR: no se convirtió ese cero en ausencia. Falta retiro de
instrucciones con identidad efectiva, cobertura IRQ/DPC y pérdidas de eventos.
**Cero ciclos restados; cero certificado temporal exclusivo**. Los picos y límites
de v49/v50 siguen históricos, no nuevas mediciones de v51.

RFv49 continúa local/secundario. Su validación de paquete reproducía resultados,
no conformidad arquitectónica, y conservaba discrepancias RF. El nuevo control ROM
de arranque con17 registros pasó en su alcance; no lo convierte en certificado de
RF, reloj, motor486/JIT o emulador completo.

## 10. ¿Cuánto almacenamiento se utilizó?

El usuario amplió explícitamente el crecimiento permitido de5 a **10 GB**; se
mantuvieron reserva25GB y suspensión de discos/capturas grandes por debajo35GB.

| Métrica | Lectura |
|---|---:|
| SSD libre inicial real | 82.962 GB |
| SSD libre en lectura de cierre | 185.823 GB |
| Mínimo libre observado | 59.242 GB |
| Máximo uso global observado del SSD | 963.302 GB |
| Datos propios al cierre antes del sello | 2.158 GB |
| Crecimiento neto del ámbito medido | 2.158 GB |
| Máximo propio muestreado | 2.196 GB |
| Cota conservadora de pico propio | 2.493 GB |

No se midió continuamente el pico exacto. La cota incluye rounding por clusters,
reclamación por compresión, temporales verificados, una compresión RAM y margen
de administración/cache. Las variaciones globales ajenas no se atribuyen a v51.
El recibo [posterior al sello](storage-final-after-seal.json) contiene la lectura
final más reciente y los bytes exactos. Todas las muestras quedaron sobre35GB.

| Archivo nuevo de mayor tamaño | Lógico | Datos físicos |
|---|---:|---:|
| `performance-v51\StreetChaves486-r1\vm\disk-cas-lab.img` | 0.528 GB | 0.195 GB |
| `performance-v51\StreetChaves386-r1\vm\disk-cas-lab.img` | 0.528 GB | 0.187 GB |
| `performance-v51\GDI-contract386-r2\vm\disk-cas-lab.img` | 0.528 GB | 0.133 GB |
| `performance-v51\GDI-contract386-r1\vm\disk-cas-lab.img` | 0.528 GB | 0.133 GB |
| `performance-v51\GDI-actual-debug386-r1\vm\disk-cas-lab.img` | 0.528 GB | 0.133 GB |

RAW dispersos verificados, sin fallback denso; ROM compartida de sólo lectura;
capturas finales de32MiB, trazas acotadas/procesadas incrementalmente y compresión
NTFS cerrada con SHA idéntico. Se redujeron195.238.348 bytes, sin eliminar evidencia
única, resultados negativos o maestros. No se creó ZIP de documentación con discos.

## Integridad, reproducción y alcance

**17.003 rutas protegidas/13.073 archivos únicos y los3.364 hashes heredados
permanecieron iguales**. El sello padre v50 es
`58517bc861e5c097b52da157a634ebee906b76c1364b4c62580909a35ba410ab`.
La validación nueva conserva separadamente positivos, negativos e incompletos.
[Validación](validation.json), [reproducción](REPRODUCIR-ES.md),
[sello](EVIDENCE-SEAL.json), [verificación](SEAL-VERIFICATION.json),
[recibo final](FINAL-RECEIPT.json).

Nuevo en v51: ensayos/contratos detallados arriba. Histórico conservado: v49/v50,
RF local y limitaciones temporales. Preparado sin ejecutar: lanzamiento386 desde
instalación verificada y fuentes intermedias sustituidas por los ensayos efectivos.
Ninguno se cuenta como ganancia, compatibilidad o estabilidad obtenida.
