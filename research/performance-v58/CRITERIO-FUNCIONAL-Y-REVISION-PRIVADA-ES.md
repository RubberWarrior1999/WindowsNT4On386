# Criterio funcional y revisión de candidatos v58

La prioridad reafirmada por el usuario es conservar las FLAGS requeridas,
atomicidad y funcionalidad. Se aceptan cantidades distintas de instrucciones,
EIP y temporales distintos cuando cada versión continúa correctamente. La
expansión inline de CMPXCHG/XADD y la reorganización de código tienen prioridad
si se demuestra que existe espacio suficiente y reutilizable.

Esta hoja organiza la evidencia; no modifica Performance-R53 ni Strict y no
admite automáticamente ningún candidato.

## Qué decide la revisión

- Igual resultado y FLAGS definidas en las fronteras funcionales prometidas.
- Igual ABI, permisos, propiedad de objetos, atomicidad y sincronización.
- Recuperación correcta sobre las instrucciones de la propia versión.
- Ausencia de corrupción y de consumidores necesarios incompatibles.
- Beneficio medido con controles y alcance explícito.

Una traza distinta no es por sí misma un defecto. Un fallo real de retorno,
FLAGS, integridad de pila, permisos o atomicidad sí requiere resolver su causa.
Un UNKNOWN se conserva como UNKNOWN. Sólo constituye una obligación de admisión
cuando corresponde a un consumidor o garantía necesaria del dominio declarado;
no se inventa un requisito universal sobre todos los inspectores posibles.

## PrepareWrite: evidencia disponible antes de una modificación privada

| Hecho | zero23 | ENTER20 |
|---|---|---|
| Helper completo y exportaciones escalares, pares aceptados | 256 + 320 | 256 + 320 |
| Muestras PIT conservadas | 384, aproximadamente 51 ciclos | 384, aproximadamente 63 ciclos |
| TF NT4 CPL3 del prefijo | 77/69 pasos, 584 eventos | 66 pasos candidatos, 264 eventos |
| Banco NT4 de argumento normal/AV | Pasa en banco conjunto de 12 casos | Pasa en banco conjunto de 12 casos |
| Taskgate CPL0 con consumidor y retorno | Pasa en banco conjunto de 24 casos | Pasa en banco conjunto de 24 casos |
| Forma del prólogo | Original conservada | ENTER reemplaza el prólogo |
| Manifiesto PE exacto, sin escribir imagen | Disponible | Disponible |
| Banco propio CPL0 en NT4: normal/TF/breakpoint | Preparado, pendiente | Preparado, pendiente |

Los negativos SS/RF del modelo 386 siguen conservados. Los cuatro controles sin
fallo pasan; los casos de límite y RF no se presentan como certificados válidos.
El dominio plano de pila propia necesita justificarse por separado y no se
generaliza a segmentos expand-down ni a RF1 arbitrario.

Los perfiles de 201.497 y 201.535 entradas permanecen separados. La cohorte nueva
de 201.535 demuestra sus predicados por entrada; por sí sola no sustituye una
prueba de propiedad y vida útil. La composición se apoya también en los bytes
de los llamadores que crean el marco mediante PUSHFD/CLI/PUSHAD y lo mantienen
privado durante la preparación. El código posterior a la frontera común y las
llamadas originales al gestor de memoria se conservan.

La siguiente revisión debe identificar el dominio y los consumidores concretos
que quedan cubiertos por esa composición. No debe convertir la identidad de
temporales de un depurador en una condición adicional. El retorno CPL0 original
ya está probado para sus dos ramas de estado PCR; admite ediciones del manejador
y restaura los campos de la imagen posterior al despacho.

## Orden de trabajo pendiente

1. Cerrar la cola MDL actual sin duplicar coordinadores ni tocar procesos ajenos.
2. Ejecutar el control funcional CPL0 propio antes de los casos excepcionales.
3. Medir la nueva preparación de dirección XADD: cinco instrucciones a tres,
   misma ventana de 18 bytes, mismos CALL y spills. Tres pruebas nuevas pasan.
4. Ejecutar los casos de continuidad CPL0 restantes y revisar sus resultados
   funcionales con los criterios predeclarados de cada versión.
5. Revisar las obligaciones concretas de cada candidato. Si alguno satisface
   las condiciones aplicables para una variante privada reversible, preparar
   esa variante y completar sus regresiones integradas; conservar por separado
   la admisión final y cualquier decisión de publicación.

No se declara aceleración global a partir de los ciclos de componentes. No se
suman ENTER20 y zero23 ni las alternativas de AddLarge. Tampoco se convierten
seis o siete bytes de compactación de un cuerpo en bytes PE reutilizables sin
revisar entradas, referencias, metadatos y propiedad del rango.
