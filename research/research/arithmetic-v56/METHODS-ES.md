# Técnicas aritméticas v56 trasladadas desde Windows 2000

Esta carpeta añade una línea de investigación aislada. No modifica el parche,
la referencia estricta, la ISO ni los discos de este proyecto.

Incluye productos completos de8/16/32 bits con resultados de16/32/64, registros
parciales, propagación de constantes/bits conocidos y un punto fijo conservador
del CFG. Las uniones intersectan hechos de todos los predecesores modelados;
las llamadas y operaciones desconocidas no crean constantes. LOOP modifica
su contador y los conteos de desplazamiento solo usan los cinco bits efectivos.

Ejecutar las demostraciones y regresiones permanentes:

```powershell
python research/arithmetic-v56/portable_arithmetic_proofs_v56.py --output research/arithmetic-v56/validation.json
```

Auditar un PE32 propio, sin escribir el binario:

```powershell
python research/arithmetic-v56/portable_constant_audit_v56.py RUTA_DEL_BINARIO --output research/arithmetic-v56/local-audit.json
```

El adaptador entrega candidatos de descubrimiento. No traslada offsets ni
tiempos de CPU de Windows 2000. Cada proyecto debe demostrar de nuevo entradas,
relocaciones, flags vivos, datos, memoria/COW, excepciones, ABI, atomicidad,
perfiles de CPU y estabilidad. Las constantes obtenidas en un CFG conocido no
cierran por sí solas las entradas indirectas desconocidas. El adaptador PE32 no
se presenta como decodificador NE ni x64.

No plegar pruebas de hardware: el producto417A000h*81h es matemáticamente
constante, pero se usa para observar fallos de MUL en la detección de CPU.
Reemplazarlo por un resultado previsto elimina esa observación. La validación
incluye este rechazo y el contraejemplo de entrar con ECX libre.

Las 37 pruebas portables conservan mitades altas no nulas y validan productos,
registros parciales y flags finales del plegado condicionado. Su PASS certifica
la técnica y el adaptador, no un sitio local ni la integración en Windows.

Las constantes de descubrimiento deben invalidarse si su definición depende de una reubicación PE o de un fixup NE. En TOOLHELP, MOV AH,0 es modificado por el cargador mediante KERNEL ordinal114; no es un cero ejecutable. La certificación v56 está en el proyecto de origen.
