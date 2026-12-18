Revisión de VGA.SYS, VIDEOPRT.SYS y VGA.DLL

VGA.SYS: no encontré BSWAP/XADD/CMPXCHG ni importaciones Interlocked.
VIDEOPRT.SYS: tampoco hay nuevas atómicas que sustituir. VideoPortCompareMemory,
VideoPortMoveMemory y VideoPortZeroMemory reenvían al kernel; sus RVA de exportación
apuntan a cadenas de reenvío, no a código de copia local.

VGA.DLL: preparé un prototipo separado para sus 13 reemplazos de BSWAP. Conserva
el selector de CPU y los bytes nativos del 486. La operación del 386 trabaja
directamente sobre EAX/EDX, con PUSHFD/XCHG/ROR/XCHG/POPFD, sin el segundo PUSHAD
ni CLI ni otra llamada PIC. Conserva todos los registros ajenos y EFLAGS.
Los bloques pasan de 15 a 6 instrucciones ejecutadas, incluido su salto final;
el selector común de CPU permanece igual. Esto no es una medida de tiempo.
Pasaron 2704 casos, 13 perfiles de CPU y dos bases de carga.

No está en la ISO v22: es un prototipo de análisis independiente y aún no se ha
probado en un arranque con una carga gráfica real. La siguiente oportunidad
es elegir CPU una vez por bucle de conversión (p. ej. alrededor de 0x8F14/0x8F58),
pero hay entradas indirectas que deben demostrarse. Se conserva la anchura y el
orden de accesos a puertos, latches y memoria de vídeo.
