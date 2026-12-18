NT4-386 v22: integración de XCHG, LOCK AND y BTS protegido en WIN32K
Fecha: 2026-12-02

ISO: C:\Users\user\Downloads\Windows NT 4.0 - 386 v22 guarded BTS experimental.iso
Tamaño: 548872192 bytes
SHA-256: 1d68464ff9df13af8ab852f99505f889fb3f2aa31f9289c27e706d0b4ed896bb
La ISO v21 y la VM definitiva v20 se conservan intactas.

CAMBIOS INTEGRADOS
NDISTAPI.SYS: seis bucles completos de intercambio mediante CMPXCHG/JNE se
sustituyen en el 386 por XCHG, conservando el valor anterior en EAX y las banderas
del CAS exitoso. RVA: 0x3A8, 0x43A, 0x854, 0x96C, 0xB2C, 0xD29.
HALNCR.DLL: bucle 0x360E..0x361B (CMPXCHG en 0x3612) usa LOCK AND en el 386.
Se devuelve el valor anterior y el resultado calculado para conservar también
EAX/ECX, aunque el flujo original los sobrescribe. Se añaden alternativas directas
para las otras tres instrucciones XADD/CMPXCHG del módulo; no se dejan dependiendo
del manejador #UD del kernel. La rama nativa conserva el bucle original completo,
incluidas sus relocaciones y su prefijo LOCK.

WIN32K UP Y MP
Se integran once llamadas, no doce: se conserva la adquisición condicional del
propietario de hilo en 0x1B524. Las dos llamadas WS2IFSL también permanecen iguales.
Los once RVA integrados son: 0x5db5, 0xb466, 0xb5a5, 0xb69e, 0xc76a, 0x12bcd, 0x15119, 0x1fcd5, 0x2ee7d, 0x9008e, 0x99988.
El sitio 0x5DB5 parecía un OR variable; el análisis de su función completa muestra
MOV ESI,0x8000 en 0x5D7A, por lo que también activa el bit 15.

No se elimina la condición de la palabra completa. El auxiliar compartido admite
únicamente el 386 real con la política UP existente. Comprueba que el nuevo valor
es esperado OR 0x8000 y que el DWORD está alineado, prepara memoria mediante el
auxiliar normal y, con interrupciones desactivadas, compara otra vez el DWORD
completo. Solo al coincidir ejecuta LOCK BTS. Si difiere, devuelve el valor actual
y conserva íntegramente el valor del otro hilo; la escritura del mismo valor
reproduce el intento de escritura del CMPXCHG fallido. Conserva registros,
EFLAGS aritméticas, IF y RET 4 de la llamada fastcall original. La información de
fallo identifica InterlockedCompareExchange del kernel vinculado, entrada +4.
Si el operando no cumple la forma/alineación, deriva al auxiliar original, que ya
tiene su alternativa directa del 386. El 486 y superiores derivan siempre a la
rutina nativa original. No se añaden importaciones ni se altera el enlace de VGA.

Por qué no basta un BTS incondicional: esperado=0x00000007, actual=0x00010007.
El CAS debe fallar y conservar 0x00010007; BTS a ciegas produciría 0x00018007.
La comprobación protegida conserva el cambio de otro hilo y evita ese error.

PRUEBAS
2.714 casos de código final: 1.224 de controladores, 96 del bucle AND, 86 de
paginación de controladores, 1.280 de llamadas WIN32K y 28 de errores/COW/cambios
concurrentes. WIN32K se probó con los auxiliares reales de los kernels UP y MP,
13 perfiles de CPU, dos bases de carga, IF=0/1 y conservación de registros/banderas.
Además, 88 casos verifican la instrumentación de diagnóstico, que no se distribuye.
Los clones normales 386/486 arrancaron con WINLOGON original, sin bugcheck y con
los once desvíos y el auxiliar exactos. En clones diagnósticos, dos hilos hicieron
64 rondas cada uno de crear DC/bitmap/pincel/pluma, seleccionar objetos y fuente,
dibujar blanco/negro, comprobar píxeles/tipos, restaurar y borrar objetos.
Los once sitios se ejecutaron en ambas CPU: 4660 llamadas y
4660 BTS en el 386; 4635 llamadas y cero
BTS en el 486. Sin errores de los trabajadores ni BSOD. Todas las pruebas fueron
invisibles. Los contadores no sirven como medición de velocidad ni de arranque.

ISO Y LIMITES
Cambian cuatro rutas PE y LAYOUT.INF. Se verificaron ambas vistas ISO/Joliet,
checksum PE, boot El Torito y 20.406 alias de archivo ajenos al cambio. Se corrigió
también el tamaño HALNCR de la sección SourceDisksFiles.x86. Los archivos PE finales
son idénticos a los probados; esa finalización cambió solo cinco bytes de tamaños
en LAYOUT.INF. El SHA anterior de las preparaciones se conserva en build.json.
No se repitió una instalación limpia completa. Los caminos del HAL NCR y del
dispositivo TAPI tienen pruebas de instrucciones/paginación/concurrencia; no se
afirma validación de hardware NCR ni de tráfico TAPI real. El ámbito 386 sigue
siendo un procesador, RAM ordinaria inferior a 32 MiB y sin escritores NMI/DMA.
No se ha medido si el BTS protegido acelera estas llamadas. La corrección de la
comparación completa se conserva incluso cuando limita la simplificación.

VIDEO, REVISIÓN SEPARADA
VGA.SYS y VIDEOPRT.SYS: cero opcodes BSWAP/XADD/CMPXCHG en sus secciones ejecutables.
MoveMemory, CompareMemory y ZeroMemory de VIDEOPRT reenvían al kernel. Se conservan
las anchuras y el orden de accesos a puertos y memoria del dispositivo.
VGA.DLL: prototipo separado, NO incluido en esta ISO, que simplifica los 13 cuerpos
BSWAP del 386 de 15 a 6 instrucciones ejecutadas, sin el segundo PUSHAD/POPAD ni
CLI; mantiene selector y bytes nativos del 486. Pasó 2.704 casos, 13 perfiles y
dos bases. Aún no tiene prueba de arranque/carga gráfica real ni mejora temporal
medida. Detalle: reports/video-study-v22/README-ES.txt.

MAPAS Y FUENTES
sites.csv: todos los lugares nuevos y sus auxiliares.
validation.json: evidencia de invitados, SHA y límites.
cas-folds-v22/*.json: asm, RVA, hashes y metadatos por binario.
cas_folds_v22.py y make_atomic_v22_iso.py: construcción y empaquetado.
guest_gdi_v22.py: instrumentación y carga de prueba, solo para clones.
