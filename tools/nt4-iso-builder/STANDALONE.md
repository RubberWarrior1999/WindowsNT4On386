# WindowsNT4On386 ISO Builder — parche integrado

Aplicación portable para Windows 10/11 x64. Abre WindowsNT4On386-ISO-Builder-v0.1.0-win-x64.exe, selecciona tu ISO original compatible y pulsa Crear ISO. Python, Tkinter, perfiles y el paquete de parche están integrados. No hace falta un paquete externo ni conexión de red durante el uso.

La carpeta de trabajo y el nombre de salida se proponen automáticamente en Descargas con un identificador único; se pueden cambiar. Se mantienen destinos nuevos, registros, parciales y verificación completa. Se requieren al menos 35 GB libres y reserva de 25 GiB. No se modifica la ISO original ni se ejecuta un instalador en el host.

Única base admitida: edición inglesa NT4ALIVE SP6 exacta del proyecto, 516427776 bytes, SHA-256 e2717fd1182c7a00c32001ebb0f769b49fdf66a72a2b3984c2198ad4de719a2a. Esa ISO no se incluye. El programa se ejecuta en el equipo moderno que prepara el medio, no dentro de NT4 o en el 386.

Resultado: ISO v25 experimental, 554196992 bytes, SHA-256 09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606. El recurso v2 usa referencias a bytes del origen para todos los bloques modificados o añadidos; no es una ISO independiente. Conserva los componentes exactos y el arranque del medio v25 validado.

Server, Enterprise y Terminal Server permanecen bloqueados hasta tener sus propios medios y validación. No se integra Performance-R53 ni experimentos posteriores. La comprobación de construcción no sustituye una instalación limpia o prueba física nueva.

La versión EXE usa el motor compartido dentro de un hilo de trabajo. La verificación de runtime se realiza sin Python en PATH y con ventana nativa oculta. Las pruebas sintéticas pequeñas simulan espacio solo en sus fixtures; la guarda real no cambia.

Para CLI: usar --source ISO y opcionalmente --work, --output y --report JSON. Al no tener consola, --report guarda el resultado en un archivo nuevo. El botón Verificar ISO permite comprobar medios o parciales completos antes de recuperarlos bajo otro nombre.

SHA256SUMS.txt fija los assets; BUILD-INFO.json identifica el commit y el recurso integrado; THIRD-PARTY-NOTICES.txt incluye licencias del runtime. El código propio usa MIT. No se incluye ISO de Windows, clave de producto ni firma Authenticode.

Las fuentes y resources/ permiten recompilar con Windows x64, Python 3.14.7 y requirements-build.txt. Las versiones anteriores y los respaldos de historial se conservan de forma privada para restaurar. La etiqueta y main apuntan al único commit consolidado de esta entrega.
