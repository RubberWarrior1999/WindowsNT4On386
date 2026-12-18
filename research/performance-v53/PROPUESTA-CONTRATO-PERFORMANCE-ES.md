# Propuesta formal: Performance con representación versionada

Estado: **BORRADOR PARA DECISIÓN DEL USUARIO. NO ADOPTADO.**
El contrato vigente, Strict, la ISO v25 y los resultados anteriores permanecen
intactos. La aceptación de esta propuesta no admitiría automáticamente ningún
candidato. Se propone un perfil experimental separado, **Performance-R53**.

## 1. Problema que resuelve y límite fundamental

Una reescritura cambia bytes ejecutables. Si el contrato exige conservar el valor
de cualquier lectura de esos bytes, ninguna reescritura que cambie al menos un byte
puede satisfacerlo para todos los programas: basta un lector que devuelva ese byte.
V52 demostró un caso más útil que un checksum: PolyTextOutW acepta un lpstr alineado
en ventana+6, recibe U+03D6 frente a U+C644 y dibuja 100 píxeles distintos. Las 15
llamadas son válidas. Este contraejemplo queda íntegro y sigue siendo una
incompatibilidad de datos observables; no se reclasifica como error del instrumental.

El perfil propuesto permitiría identificar cambios de **representación versionada**,
sin prometer identidad binaria o equivalencia de programas cuyo resultado dependa
del valor original de esos bytes. Esto limita expresamente su compatibilidad.

## 2. Objetos formales y relación entre estados

Para cada candidato se fijaría un manifiesto M con:

- Hashes de las imágenes exactas de referencia y alternativa.
- Conjunto finito R de bytes de representación que pueden cambiar: instrucciones
  concretas, checksum PE y sólo los metadatos adicionales que se justifiquen.
- Entradas legales, salidas y fronteras semánticas B; mapeo de los EIP entre versiones.
- Dominio de aplicación D: interfaces, cargas, proveedores y supuestos de vida útil,
  propiedad, permisos y sincronización realmente demostrados.
- Inventario de consumidores de código, su clasificación y su evidencia.

En una frontera común b de B, la relación S0 ~M S1 exige los mismos ocho GPR, seis
flags aritméticas definidas y demás estado arquitectónico prometido, salvo un mapeo
de PC explícito. La memoria lógica observable fuera de R, los objetos, permisos,
propiedad, sincronización y estado de dispositivos deben corresponder. No se pueden
introducir escrituras fuera de R por el simple hecho de cambiar de versión.

Para entradas del dominio D con los mismos **datos lógicos consumidos**, se exigiría
igual traza funcional: retornos, errores, píxeles, operaciones de memoria, efectos de
sincronización y resultados concurrentes. Esta igualdad no se deduce sólo de los
registros finales: requiere composición con la función y contratos de llamadores.

Una lectura intencional de R puede devolver la representación de su propia versión.
Su resultado y las consecuencias que dependan de él pueden diferir. Esos programas
se documentan como dependientes de representación y no se declaran equivalentes en
la comparación funcional ordinaria. Esto **no** autoriza fallos del sistema, pérdida
de protección de memoria, alteraciones de atomicidad ni evasión de verificaciones
de integridad. Un consumidor que pueda comprometer la ejecución o recuperación
necesita una prueba específica de compatibilidad aunque lea código deliberadamente.

La propuesta no es una certificación universal de todos los programas posibles.
Las afirmaciones de compatibilidad deben nombrar D y los observadores cubiertos.

## 3. Ocho nociones que no deben confundirse

| Noción | Garantía propuesta |
|---|---|
| Equivalencia funcional | Igual comportamiento ordinario para iguales datos lógicos dentro de D, incluidos errores y píxeles. No se cambia para compensar un candidato incorrecto. |
| Equivalencia arquitectónica | Cada versión debe ejecutar correctamente sus propias instrucciones en el modelo de CPU certificado. No se exige que sus secuencias internas sean idénticas. |
| Equivalencia excepcional | En accesos y fronteras funcionales conservados, igual tipo de fallo, dirección, clase de acceso, estado exigido y posibilidad de recuperación. Cualquier relación de contextos necesita una justificación, no una excepción genérica. |
| Registros y flags | Igualdad completa en las fronteras prometidas. No se presuponen registros muertos, flags ignoradas ni valores undefined favorables. |
| Interfaces | Igual ABI, limpieza de pila, entradas/exportaciones, estructuras, vtables y contratos de propiedad. Una interfaz nueva optativa es otro modo de despliegue, no sustitución ABI transparente. |
| Estados intermedios | TF, breakpoints y recuperación deben funcionar sobre el código real de cada versión. Los temporales y flags intermedios pueden diferir sólo si la transformación lo documenta y se prueba su continuidad. Se conservan las limitaciones RF conocidas. |
| Identidad binaria | No se promete dentro de R. Fuera de los cambios declarados no se permite una diferencia accidental. Strict conserva su contrato y sus archivos. |
| Bytes de código como datos | El lector obtiene los bytes reales de su versión. Se conserva el contraejemplo v52 y se declaran sus incompatibilidades, sin presentarlas como equivalencia de salida. |

## 4. Clasificación obligatoria de consumidores

1. **Consumidores necesarios para ejecutar o recuperar:** cargador, reubicaciones,
   entradas interiores, decodificadores, código generado/copiado, trampolines,
   manejadores de excepción, unwinding, instrumentación y depuradores. Su legitimidad
   no desaparece por inspeccionar código. Deben excluirse justificadamente respecto
   de R o probarse compatibles con la nueva representación. UNKNOWN bloquea admisión.
2. **Inspección de versión o integridad:** hashes, firmas, verificadores y herramientas
   de diagnóstico pueden detectar correctamente otra imagen. No se falsifican sus
   resultados, no se desactivan sus comprobaciones y no se declara que sigan aceptando
   una imagen distinta. Se documenta la incompatibilidad y su efecto operativo.
3. **Aplicaciones que usan R como datos:** por ejemplo el texto de v52. Su salida puede
   cambiar en Performance-R53 y se declara expresamente. Si deben conservar la salida
   original, necesitan la referencia original o una ruta que no modifique esos datos.
4. **Lectores no caracterizados:** la ausencia de referencias literales, muestras o
   ejecuciones observadas no prueba su inexistencia. Se mantienen como obligación
   abierta y se acota el dominio de compatibilidad que realmente pueda certificarse.

No basta renombrar un consumidor necesario como “inspector intencional” para aprobarlo.

## 5. Consecuencias e incompatibilidades conocidas

- El caso v52 seguirá dibujando caracteres y píxeles distintos si lee la ventana
  modificada. Aceptar el perfil supone aceptar esta diferencia de representación.
- Herramientas que esperan un hash, firma, disassembly o patrón exacto pueden rechazar
  la imagen. Se conserva la referencia y el manifiesto; no se eluden esos rechazos.
- Un copiador/generador que presuponga las instrucciones antiguas puede romperse.
  No queda autorizado por el perfil: debe investigarse y verificarse antes de admitir
  el candidato en el dominio que lo incluya.
- Una versión experimental de sistema no asegura el comportamiento original de toda
  aplicación fuera de D. Debe poder retirarse mediante un checkpoint original íntegro.
- La aprobación del perfil no cierra las tablas modificables, callbacks, procedencia
  de buffers, depuración o recuperación de GDI32 y DDRAW.

## 6. Solución de GDI32 que conserva la ruta original fuera del dominio

Una selección dentro de la función ya parcheada **no resuelve** el problema general:
los bytes originales ya cambiaron y otro lector puede observarlos antes, después o
desde otra API. Un fallback aritmético no puede devolver por sí solo la antigua
representación a todos esos lectores.

Existe una alternativa legítima más limitada: conservar el GDI32 canónico y su
entrada original, y ofrecer una copia optimizada **optativa** a una aplicación cuyo
dominio esté certificado. La aplicación elige esa ruta fuera de la llamada, con
datos de procedencia y vida útil demostradas; las demás aplicaciones siguen usando
el original. Las copias históricas .p34txt sólo son una referencia de colocación:
sus bytes y referencias deben verificarse en la imagen actual, sin transferir el
certificado antiguo. Una prueba de ese modo no se llamaría integración del GDI32
canónico ni optimización general de NT4.

Un guard dinámico que inspeccione todas las estructuras/cadenas/desplazamientos
añadiría lecturas, posibles fallos y trabajo proporcional a la entrada. Debe medirse
y probar su orden de accesos y recuperación; no se presume gratuito ni admisible.
Se comparará su costo con el ahorro histórico de unos 20 ciclos de ventana. Una
selección estática una vez por aplicación es otro caso y debe contabilizarse aparte.

## 7. Criterios de admisión de cada candidato

Tras una eventual aprobación del perfil se exigiría, por separado:

1. Manifiesto exacto de diferencias, identidad PE, referencias, reubicaciones e
   integridad del código cargado; nada fuera de R sin justificación independiente.
2. Relación matemática no vacía con ocho GPR y seis flags finales, componible con
   función y llamadores, sin repetir pruebas ya válidas salvo necesidad concreta.
3. Procedencia, propiedad, vida útil, permisos, sincronización y concurrencia cerrados.
4. Clasificación y cierre de los consumidores necesarios del punto 4, con un dominio
   D verificable. No sustituir pruebas por el censo de transferencias.
5. Fallos, TF/breakpoints y recuperación reales sobre cada versión; se conservan todos
   los resultados negativos, incluidos el alias y las discrepancias del instrumental.
6. Pruebas funcionales de API y píxeles; A/A y A/B con estados iniciales comparables,
   validaciones fuera del intervalo temporizado e incertidumbre adecuada al ahorro.
7. Una modificación única en una copia privada, seguida de estabilidad propia,
   concurrencia, apagado nativo, reinicio y persistencia. No promover otra ISO.

## 8. Decisión que se solicita

Autorizar **el uso del perfil experimental separado Performance-R53**, con las
consecuencias anteriores, para evaluar futuras admisiones acotadas. No reemplaza
Strict ni el contrato anterior, no elimina el contraejemplo, no aprueba una imagen
concreta y no permite omitir obligaciones pendientes. Sin esa decisión seguirá
vigente el contrato anterior para las admisiones; se continuará el diagnóstico,
DDRAW, las pruebas de componentes y las alternativas independientes autorizadas.
