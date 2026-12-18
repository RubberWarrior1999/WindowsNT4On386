# Máscara PFN: equivalencia del sufijo con alias físicos de datos

Se reutilizan los bytes de la referencia y del candidato positivo v56, sin construir
otra imagen de Windows. La hipótesis nueva elimina la suposición de regiones de datos
disjuntas: distintas páginas virtuales pueden compartir la misma página física.

El modelo empieza en la máscaraFA17E y llega aRET16 o al respaldoF9F60 antes de
ejecutarlo. La traducción conserva los12bits de offset y usa una función de página
física arbitraria, estable y no necesariamente inyectiva. La memoria es un array
global de bytes físicos; no se inicializan campos incompatibles como si fueran
independientes. Hay testigosSAT de alias del destino con un registro guardado en
pila y con lasFLAGSusuario guardadas.

Resultado:5pares de caminos no vacíos conservan los ochoGPR,FLAGS,memoria física
extensional,retorno/frontera y la secuencia de accesos explícitos con dirección,
tamaño,valor yPCmapeado. Los20cruces restantes son inviables. No hay UNKNOWN o
contraejemplos en esta propiedad. Son consultas nuevas; las v56 no se repiten.

La comprobación independiente ejecuta los bytes enUnicorn con páginas respaldadas
por el mismo buffer físico del anfitrión, no con dos copias que inicialmente tengan
el mismo valor. Pasan576entradas pareadas nuevas,1152invocaciones, nueve familias:
control independiente; destino sobreEDX/ECX/EAXguardados; FLAGSusuario; alias entre
pila ytrap; argumento comparand; dirección de retorno; yFLAGSdelkernel guardadas.
Una especificación independiente aplica las escrituras físicas en orden y calcula
losPOP/FLAGS/retorno esperados; comprueba páginas enteras y trazas de datos.

El primer lanzamiento del oráculo tenía un error sintáctico antes de ejecutar;
se corrigió sin repetir casos aceptados. Los controles independientes nuevos
verifican el instrumento de alias; no constituyen otra campaña v56.

## Límites que permanecen

- El teorema cubre el sufijo, no todos los prefijos o consumidores del servicio.
- La fuente de instrucciones es fija y está separada de los datos: no se demuestra
  automodificación, lectura de código como datos o una memoria unificada de código.
- La traducción es estable y los accesos son RAM ordinaria. No se certifican pagewalk,
  bitsaccessed/dirty,MMIO,permisos,COW,fallos,depuración,NMI,DMA ovidaútil de Windows.
- Los alias artificiales con marcos privados no se declaran entradas válidas de una
  APIWindows ni una autorización para exponer memoria del kernel.
- La interpretación CPU necesita imágenesPOPFD y retornos válidos; el banco concreto
  los mantiene. La relación abstracta no certifica ejecución legal de cualquier
  valor de flags o dirección cargado desde memoria arbitraria.

La rutaNMIreal sigue siendo taskgate/TSS/HAL; no se sustituye por el modelo de un
marco vacío sobre la misma pila. Este avance cierra una propiedad adicional de
datos del candidato; no concede admisión ni mide un ahorro integrado.

Evidencia: `summary.json`, `independent-byte-oracle.json`, `oracle-plan.json` y
consultasSMT preservadas bajo `performance-v57/SMT/PFN57-physical-alias-tail-*`.
