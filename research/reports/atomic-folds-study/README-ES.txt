ESTUDIO DE OPERACIONES ATOMICAS DEL 386 / NT4 - NO INTEGRADO

La version activa sigue siendo v15. Este estudio solo escribe informes y
prototipos: no modifica DLL, kernel, drivers, discos ni configuracion de la VM.

RESULTADOS CONCRETOS
1. CSRSRV.DLL: RVA 22EE, 2302, 248B, 2568 y 2835. El bloque
   F0 0F C1 01 40 (LOCK XADD [ECX],EAX; INC EAX), con EAX=1, admite
   LOCK INC DWORD PTR [ECX] porque el EAX producido y CF estan muertos
   en todos los caminos comprobados. Los otros flags aritmeticos coinciden.
2. KERNEL32!InterlockedExchange: entrada RVA 5138, CMPXCHG RVA 5143,
   reintento en NOP RVA 5142. MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX
   puede sustituir el bucle, devolviendo el valor anterior y conservando
   los registros, flags finales y RET 8 del original.
Estos seis son prototipos, no parches instalados. Antes de integrarlos hace
falta selector 386/486, revision final de entradas/relocaciones/PE, pruebas
de paginacion y COW, y arranque completo. La ruta 486+ debera seguir nativa.

FAMILIAS INVESTIGADAS
LOCK INC/DEC: incremento/decremento; preservan CF.
LOCK ADD/SUB: suma/resta; producen flags aritmeticos.
LOCK AND/OR/XOR: operacion logica; cambian flags, con AF indefinido.
LOCK NOT: invierte todos los bits; conserva los flags.
LOCK NEG: complemento a dos; cambia flags aritmeticos, CF=(valor anterior!=0).
LOCK BTS/BTR/BTC: activa/desactiva/invierte un bit y entrega su valor
  anterior en CF. ZF se conserva; OF/SF/AF/PF quedan indefinidos.
XCHG con memoria: intercambio atomico con bloqueo implicito; conserva flags.
Todas estas formas con destino en memoria existen en el 386 y pueden
ejecutarse en Ring 3 con los permisos normales de memoria. CLI/STI no
estan disponibles para implementar un CAS generico en Ring 3 con IOPL=0.

CONDICIONES PARA SUSTITUIR UN BUCLE CAS
Hay que demostrar que el bucle calcula exactamente una operacion admitida,
sin condiciones adicionales ni efectos laterales, y tratar el valor anterior,
temporales, flags, entradas interiores y direcciones. El CMPXCHG que termina
con exito deja flags de comparacion igual; una operacion RMW normalmente no.
Se deben restaurar esos flags o demostrar que no se leen. LOCK NOT no es
intercambiable sin mas con XOR -1 si se consumen flags. BTS/BTR/BTC devuelven
un bit, no el DWORD anterior. El indice de registro 47 puede acceder al
segundo DWORD: no equivale a usar bit 15 del primer DWORD tras aplicar &31.
Una operacion atomica simple no implementa por si sola un CAS generico.

ALCANCE Y LIMITES DE LA BUSQUEDA
417 sitios fuente de kernel/drivers y 638 PE de modo usuario examinados.
205 coincidencias decodificadas de modo usuario NO equivalen a 205 sitios
de codigo confirmados: algunas secciones ejecutables contienen tablas.
Se excluyen metadatos PE conocidos, pero aun hace falta revision manual.
El inventario nativo se actualizo con el analizador final. La simplificacion
simbolica de NOT/NEG se amplio durante el primer barrido de usuario y no
se volvio a aplicar a los 638 PE; KERNEL32 se reanalizo por separado.
Por ello, no se afirma ausencia global de candidatos NOT/NEG/logicos/bits.
Los 142 sitios nativos con salida XADD muerta ya usan LOCK ADD en v15.
Las alternativas INC/DEC/SUB listadas se solapan y no representan nuevos
sitios que dejen de provocar excepciones ni una mejora de velocidad medida.
Los CAS con contador enmascarado de WIN32K y los indices modulo 10 del
kernel requieren preservar su protocolo; no admiten un INC/OR ciego.
La busqueda adicional de llamadas cubre IAT directo y thunks de imports;
no sigue GetProcAddress ni todos los alias indirectos. Ver import-call-review.json.
Se hallaron 2.284 llamadas atomicas importadas, 13 a CompareExchange.
Tres bucles cercanos se revisaron: dos en WS2HELP (RVA 1F77 y 1FEC)
incrementan solo mientras el contador no es negativo; RPCRT4 (RVA 2FAD9)
enlaza un nodo antes de publicarlo. Ninguno admite INC/XCHG simple.

VALIDACION INVISIBLE
4.224 casos de los seis prototipos pasaron en CPL3/IOPL0 de Unicorn.
Se probaron valores limite/aleatorios, flags y cambios de memoria modelados
entre lectura y operacion para InterlockedExchange. No es una prueba de
paginacion real de Windows ni una prueba multiprocesador.
6.336 casos de las otras 12 primitivas pasaron valores y flags definidos.
Los 528 casos LOCK NEG producen la memoria correcta en Unicorn 2.1.4,
pero 524 discrepan en flags; el fallo se conserva en el informe, sin
convertirlo en un resultado aprobado. QEMU TCG -cpu 486, invisible y en
CPL3/IOPL0, confirmo independientemente NEG(1)=FFFFFFFF y EFLAGS=97,
igual con y sin LOCK. No se uso ni modifico la VM Windows para esa prueba.
CLI y STI generaron #GP en CPL3/IOPL0; tambien pasaron tres contraejemplos
de direccionamiento BTS/BTR/BTC con indice de registro 47.

REPRODUCIBILIDAD
Los scripts adjuntos dependen del proyecto nt4-386-audit, de sus imagenes
fuente y de las bibliotecas pefile, Capstone, Keystone y Unicorn existentes.
No se incluyen binarios de Windows ni discos. Este ZIP no es instalable.
Las direcciones son RVA, no offsets de archivo ni direcciones cargadas.

IMPORT SCAN COUNTS
{
  "user_pe_files_screened": 638,
  "call_sites": 2284,
  "apis": {
    "InterlockedIncrement": 930,
    "InterlockedDecrement": 1065,
    "InterlockedExchange": 268,
    "InterlockedCompareExchange": 13,
    "InterlockedExchangeAdd": 8
  },
  "compare_exchange_calls": 13,
  "compare_exchange_backward_loop_candidates": 3
}

FUENTES / SOURCES (Intel primary documentation)
https://read.seas.harvard.edu/~kohler/class/aosref/i386.pdf
https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf
https://intel.github.io/SDM/instruction/CLI.html
https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf
