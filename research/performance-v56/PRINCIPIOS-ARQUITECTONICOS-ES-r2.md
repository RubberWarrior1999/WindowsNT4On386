# Principios comprobados y traslado metodológico

Este documento identifica métodos útiles para Windows 2000 y XP386. No copia
binarios, offsets, estructuras, medidas ni certificados de NT4 hacia esos sistemas.
Las pruebas y capturas de v56 permanecen limitadas a sus imágenes y dominios.

## Selección efectiva antes de optimizar

En NT4 se distinguen la imagen original, la adaptación en disco, las escrituras de
inicialización y el código residente efectivamente seleccionado. Los cuatro saltos
nativos y sus ocho escrituras, junto con la activación posterior de v25, explican
por qué encontrar una instrucción en disco no demuestra que sea una ruta activa.
Windows 2000 y XP386 necesitan repetir esa cadena con sus propias imágenes,
proveedores, variantes UP/MP y cohortes. Un contador de entrada no equivale a un
contador de instrucciones asistidas ni a un retorno completo.

## Atomicidad: precisar qué operación y qué participantes

CLI sólo controla la habilitación de interrupciones enmascarables del procesador
que lo ejecuta. No convierte una secuencia en un protocolo MP, NMI o DMA. LOCK y
XCHG tienen garantías distintas de una región protegida mediante IF. El manual
describe la señal LOCK# y sus condiciones, incluido XCHG con memoria, pero eso no
demuestra la vida útil del objeto ni la corrección de participantes ajenos al
protocolo. [Manual 80386: LOCK](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm).

Un contador puede conservar la suma final de actualizaciones serializadas y seguir
permitiendo lecturas partidas de64bits. Tampoco la propiedad de una palabra de
cabeza prueba la propiedad del nodo enlazado. La publicación, el consumo, la
recuperación y la reutilización de cada generación requieren obligaciones propias.
El protocolo de evento diferido encontrado en NTDLL de NT4 debe analizarse como tal;
no se sustituye por un diseño moderno de semáforo supuesto.

## FLAGS y ventanas completas

LAHF/SAHF transporta cinco flags aritméticas, usa AH y no resuelve OF ni la
restauración de IF. La variante que guarda OF con SETO y lo reconstruye necesita
AL/AX disponibles y todavía cambia la memoria residual de pila respecto a
PUSHFD/POPFD. Los resultados PIT sólo podrán atribuirse a los componentes medidos.
[Manual 80386: LAHF](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LAHF.htm),
[SAHF](https://www.scs.stanford.edu/05au-cs240c/lab/i386/SAHF.htm).

El método de Windows3.1 ayuda a separar vivacidad de cada flag y de AH, registros
parciales, excepciones y observadores intermedios. El análisis SSA de Windows2000
aporta la misma disciplina: una redefinición posterior sólo elimina una obligación
si domina todas las observaciones y fronteras excepcionales pertinentes. Ningún
coste USE16 se convierte en coste USE32 y una coincidencia aritmética no permite
eliminar el propósito diagnóstico de una instrucción.

## Fallos y depuración como comportamiento real

El manual distingue fallos con retorno a la instrucción causante de traps con PC
posterior. El #PF informa dirección en CR2 y clase de acceso en su error; una
recuperación debe conservar esas relaciones. Los diez controles de la ROM v56 son
del modelo Am386, fuera del dominio ordinario residente de las API: no certifican
la recuperación de Windows ni la clase de fallo RMW de silicio físico.
[Manual 80386: excepciones](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_08.htm).

Un breakpoint de datos observa la instrucción después de su acceso. RF permite
reintentar fallos de ejecución y no suprime traps de datos. Por ello quitar una
lectura puede conservar el retorno ordinario y alterar los eventos observables.
Performance-R53 admite estudiar una continuidad versionada concreta; no permite
ignorar un watchpoint negativo ni suponer resueltos los consumidores necesarios.
[Manual 80386: depuración](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s12_03.htm).

## Memoria y selección de optimizaciones

La relación normal debe conservar los ocho registros, las flags definidas, el ABI,
el retorno y las regiones de memoria declaradas. Una prueba por regiones exige
inyectividad de direcciones y extensión al resto de la memoria. La composición
debe demostrar la precondición del callee; el primer intento más amplio de v56 no
la implicaba en los extremos de pila y conserva su contraejemplo. El dominio
compuesto r2 declara límites conservadores, sin prometer los casos excluidos.

Las MDL y el contexto temporal128bytes de PrepareWrite son objetos diferentes.
Capacidad, propiedad, residencia, referencias y liberación no se deducen de un
balance global de llamadas. Cada sistema debe reconstruir su contrato de memoria.

La programación binaria del proyecto286 sirve para expresar solapamientos,
dependencias y obligaciones. En NT4 el conjunto admisible sigue vacío; las
variables de candidatos pendientes deben valer cero. Ciclos de un componente,
frecuencia de otra cohorte y bytes de propuestas alternativas no se suman como
una mejora integrada observada.

Fuentes metodológicas locales consultadas: `Windows31-RealMode/docs/FLAGS-FINAL-SUMMARY.md`,
`win2000-386-plan/shared-ssa-v58/README.md`, informes booleanos v45 y constantes v56,
y la cola de investigación del proyecto286. Sólo se incorporan principios;
los resultados propios permanecen en cada proyecto.

## Comprobar el mecanismo de entrada antes de componer una interrupción

La revisión final v56 encontró que el vector2 de esta NT4 usa una puerta de tarea,
con TSS propia y la HAL seleccionada, en lugar del marco sobre la misma pila del
modelo abstracto inicial. Los negativos de ese modelo se preservan, pero no se
atribuyen a una entregaNMI real de NT4. Las diferencias temporales deben seguirse
por el mecanismo efectivo y sus consumidores de diagnóstico/recuperación.
La coincidencia del número de vector entre sistemas no transfiere ni el tipo de
puerta, ni el marco, ni la ruta de retorno. Windows2000 y XP386 necesitan comprobar
sus propias IDT, descriptores y proveedores; sólo se comparte esta metodología.
Véase `native-NMI/ALCANCE-Y-CORRECCION-ES.md`.
