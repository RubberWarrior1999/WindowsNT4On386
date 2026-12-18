# Creador de ISO WindowsNT4On386 con parche integrado

Abre el EXE para Windows 10/11 x64, elige la ISO original y pulsa Crear ISO. El programa ya incluye Python, Tkinter y el recurso de parche. Propone destinos únicos en Descargas para trabajo y salida; puedes modificarlos. No hace falta seleccionar un .nt4patch, instalar Python ni descargar herramientas.

Solo admite la base inglesa NT4ALIVE SP6 exacta del proyecto, SHA-256 e2717fd1182c7a00c32001ebb0f769b49fdf66a72a2b3984c2198ad4de719a2a. No incluye esa ISO. El resultado reproduce exactamente v25, SHA-256 09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606.

El delta integrado reutiliza rangos del medio original y aplica diferencias por bloques verificadas. Se comprueban fuente, recurso, límites, salida completa y arranque El Torito. Conserva las variantes UP/MP y los CAB de v25 sin recomprimir. Se mantienen entradas de solo lectura, destinos nuevos, registros, parciales ante fallos, guarda de 35 GB libres y reserva de 25 GiB.

Workstation dispone del perfil v25 experimental. Server, Enterprise y Terminal Server siguen pendientes de sus medios y validaciones. Performance-R53 y posteriores no se integran. La construcción exacta no acredita una instalación limpia o prueba física nueva.

Para ejecutar las fuentes se necesita Python 3.11+; para usar el EXE no. [Manual completo](README.md) · [Ejecutable y recuperación](STANDALONE.md).
