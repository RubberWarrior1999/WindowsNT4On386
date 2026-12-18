# Aplicación del contrato Performance en v52

La fuente normativa conservada es `superopt-v36/REPORT-EN.md`: Performance permite
cambiar la secuencia TF/#DB, pero exige que el depurador funcione sobre el código
modificado. V51 ya verificó esta aplicación y corrigió el ensayo que no rearmaba TF.
V52 conserva esos resultados y no usa la diferencia de fronteras como motivo de rechazo.

| Obligación | Alcance y decisión |
|---|---|
| Retorno normal | La equivalencia de ocho GPR y seis flags finales sigue admitida; no se repitieron sus 30 fórmulas. La composición con la función supone iguales datos observados por el sufijo. |
| Fallos funcionales | Se conservan los cuatro pares de v51 y sus 14 campos de contexto. Son casos medidos; no prueban toda excepción, mapeo o recuperación posible. |
| Paso a paso | Son admisibles las fronteras reales de la versión nueva. Se conservan los ocho breakpoints y 36 pasos corregidos de v51. No se exige un estado artificial correspondiente a una instrucción eliminada. |
| Estados intermedios | Los temporales y flags pueden diferir dentro de una transformación permitida. Esto no autoriza diferencias en datos leídos como texto ni modificaciones de SEH o del depurador general. |
| Recuperación | Un depurador debe poder continuar desde los EIP reales de su propia versión. El prefijo y la ventana están en la misma página, pero ello no certifica por sí solo carreras de remapeo o consumidores que reconstruyan instrucciones. |
| Compatibilidad del sistema | Siguen siendo necesarias las entradas válidas, los lectores/copias de código, consumidores generados y alias entre datos y código. Un censo o una ausencia de referencias literales no cierran esas obligaciones. |

## Alias observado en v52

El ensayo corregido usa `POLYTEXTW.lpstr = base_de_ventana + 6`, dirección alineada
y legible, con un solo WCHAR. La sustitución cambia ese carácter de U+03D6 a U+C644.
Los 15 ensayos terminaron correctamente. En la fuente instalada Lucida Sans Unicode,
el texto produce 100 píxeles distintos. Los controles que copian el carácter fuera
del código demuestran que ambas ejecuciones siguen dibujando igual para el mismo
texto lógico. Es una observación de datos aceptados por la API, no un fallo de la
aritmética ni de TF.

Por tanto, la relación local debe explicitar la igualdad de los datos consumidos.
Un contrato suficiente podría excluir alias de las estructuras POLYTEXTW, sus
cadenas y desplazamientos, y de lectores/copias de código relevantes. Todavía no
se ha establecido ese contrato para todos los llamadores de la entrada instalada.
La prueba no suministra automáticamente esa exclusión ni permiso para cambiar el
perfil. Tampoco permite concluir que las cargas ordinarias de v51 tuvieran ese alias.

La decisión de v52 es **no admitir la sustitución general de once bytes con la
evidencia disponible**. La integración y el A/B temporal de una variante de sistema
quedan condicionados a esa admisión; no se presenta el ensayo de un alias DLL como
una integración del GDI32 canónico. Strict, la ISO v25, CompareExchange y los
mecanismos generales de SEH y depuración se conservan.

El primer ensayo de v52 utilizó una dirección impar: sus seis rechazos se conservan
como negativo del fixture y no se atribuyen al candidato.
