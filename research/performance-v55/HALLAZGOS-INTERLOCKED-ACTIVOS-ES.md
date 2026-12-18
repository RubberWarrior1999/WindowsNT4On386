# NT4/386: rutas Interlocked activas — checkpoint técnico

La sesión de cinco horas sigue activa hasta **2026-12-10 07:23:20 UTC**.
Este documento es un checkpoint intermedio. No hay un parche nuevo admitido,
una integración ni una mejora global de Windows confirmada.

## Procedencia y selección efectiva

Los cuerpos UP de SListPop, SListPush, CompareExchange64, AddLargeInteger y
Exfi386Increment/Decrement coinciden byte a byte con el kernel original NT4
recuperado por el hash histórico completo. El HAL instalado también coincide
con su hash original completo. KERNEL32 conserva las tres operaciones XADD
originales; sus puentes de Exchange y CompareExchange proceden de adaptaciones.
NTDLL no exporta nombres Interlocked en esta imagen; eso no excluye sus inline,
secciones críticas o rutas internas.

Los cuerpos CX8 siguen presentes en disco. La captura residente y ocho eventos
de escritura del arranque verifican cuatro saltos E9 originales de NT4 hacia
respaldos UP. No son parches nuevos. La inicialización original consulta ID/CPUID
y CX8; un censo estático de instrucciones no identifica el camino seleccionado.

La auditoría de instalación terminó: 642 PE x86, 270 exportaciones relacionadas
y 1385 sitios candidatos de decodificación posterior al386. Los errores NE/DOS,
datos intercalados y destinos no resueltos permanecen explícitos. No equivalen
a 1385 oportunidades ejecutadas ni a una prueba exhaustiva de inline alcanzables.

## Mediciones dinámicas cerradas

En el primer intervalo, incluyendo arranque y cargas privadas:

| Ruta de entrada observada | Entradas atestadas |
|---|---:|
| CompareExchange64 nativo UP | 67.537 |
| SListPop nativo UP | 33.327 |
| SListPush nativo UP | 30.460 |
| Detector físico de CPU añadido | 30.087 |
| Ayudante de compatibilidad CPU añadido | 14.969 |
| AddLargeInteger nativo UP | 6.049 |
| AddLargeStatistic original | 3.340 |

Son observaciones de la instrucción de entrada y finalización sin aborto, no
retornos de función, retiro universal o frecuencia representativa del uso diario.
Los agregados por fase/CPL y sus duraciones quedan en el análisis parcial r1.
No se suman instrucciones de una función como si fueran llamadas independientes.

El arnés r1 interpretó incorrectamente WaitAll=3 como fallo. La API admite todo
el rango 0..nCount−1 para WaitAll. Se guardaron sus 26 filas y delta completo;
no se repitieron las seis fases ya terminadas. R2 ejecutó sólo lo pendiente:
ocho historias de16 operaciones, 32 verificaciones individuales de hilos y192
muestras A/A. Las ocho historias admiten un orden que respeta cada hilo, las
precedencias estrictas de tiempo real, todos los retornos y el estado final.
Es cobertura acotada, no una prueba de todos los interleavings del sistema.

CAS completo en N4096 dio mediana **1046,1743 ciclos/modelo/operación**, incluyendo
bucle y QPC amortizado. A/A absoluto p95 fue 8,5774 /41,4137 /14,8887 ciclos en
N64/1024/4096, por encima del umbral predeclarado de1. No se usa ese banco para
afirmar ahorros de pocos ciclos ni se repite para buscar un resultado favorable.

## Contratos y límites

Hay siete relaciones normales de funciones originales cerradas por decodificación
de sus bytes, con1.120 estados independientes de Unicorn. Compare64 se cerró
con un nuevo método de48 bytes de regiones y un lema de direcciones; los dos
UNKNOWN de arrays permanecen guardados. CPU, residencia/vida útil, fallos,
depuración, concurrencia e integración son capas separadas.

- SListPush UP conserva EAX; copia Next con PUSH/POP de memoria. No se importó
  una firma moderna que prometiera un retorno diferente.
- Exfi386Increment/Decrement devuelven una máscara cruda SF/ZF, no el contador.
- AddLargeInteger salva FLAGS después del SUB que reserva pila. Cambiar esa
  reserva por LEA no conserva automáticamente sus flags finales.
- Compare64 devuelve el valor anterior y restaura FLAGS de entrada; no se debe
  imponer el ZF de CMPXCHG8B a este respaldo.
- CLI serializa participantes de interrupciones en una CPU bajo sus condiciones;
  no sustituye un lock compartido multiprocesador. El original MP usa LOCK BTS.
  Un modelo de dos CPU produjo210 violaciones entre252 interleavings al trasladar
  indebidamente el algoritmo UP, incluso dando atomicidad al decremento del contador.
- AddLargeStatistic UP tiene ADD/ADC sin CLI; MP usa instrucciones bloqueadas por
  separado. Acumulación final y lectura64 atómica son propiedades distintas.
  No se aplica a NT4 una descripción moderna que contradiga sus bytes concretos.

## Dos oportunidades medidas y sus negativos

Una ROM privada, sin discos ni NT4, ejecutó1152 muestras PIT en CPL0/386 a40MHz,
con A/B, A/A y B/B, ambos órdenes y todas las muestras conservadas. Los límites
de bloque se contrastaron con el reloj del modelo; no hubo RDTSC en el386.

| Oportunidad | Resultado de componente N4096 | Decisión actual |
|---|---:|---|
| Reutilizar sólo cache positivo1 del detector | ahorro60,0007 ciclos; A/A-B/B p95 0,0041 | No admitir incondicionalmente |
| Quitar recarga redundante del argumento AddLarge | ahorro3,9981 ciclos; A/A-B/B p95 0 | No admitir incondicionalmente |
| Coste de cache0, manteniendo detector original | penalización33,9985 ciclos | Incluir en el balance |

Las relaciones normales conservan todos los GPR, flags definidas, retorno y
memoria de pila residual dentro del dominio descrito. La recarga eliminada ocupa
3 bytes; el wrapper de cache añade25 bytes junto al detector conservado.

Los watchpoints del propio386 emulado dan un negativo decisivo: sobre el cache,
original/candidato producen0/1 traps; sobre el argumento de pila AddLarge,
producen2/1. Cambiar el número de eventos #DB impide una sustitución incondicional
que prometa la misma observabilidad. No se debilita el contrato para aprobarla.

El cache necesita más de36,17% de entradas positivas para compensar su coste frío
en este componente y colocación. Todavía falta medir esa condición en las entradas
reales;30.087 entradas totales no significan30.087 ahorros de60 ciclos.

## Próximo trabajo viable

Medir el estado0/1/2/otro/no-legible del cache en cada entrada del detector y los
caminos bajo/alto/éxito/fallo de Compare64 con contadores agregados. No producir
una variante de disposición de ramas si las frecuencias no justifican su coste.
Mantener el original cuando falle una obligación y continuar los contratos de
memoria, interrupciones y consumidores. Compartir con Windows2000/XP386 el método
de selección/procedencia, contratos y negativos, sin offsets, layouts o certificados.

Referencias primarias de comparación: [WaitForMultipleObjects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects),
[_InterlockedAddLargeStatistic](https://learn.microsoft.com/en-us/cpp/intrinsics/interlockedaddlargestatistic),
[LOCK del386](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm).
Las páginas actuales de Windows no certifican por sí solas el ABI histórico de NT4.
