# Preparación de Server, Enterprise y Terminal Server

El usuario solicitó incluir Windows NT Server 4.0 Enterprise Edition junto con Server y Terminal Server. Confirmó que todavía no dispone de las ISO. La revisión r2 prepara la selección y el aislamiento de perfiles. Workstation sigue usando su perfil experimental v25; las otras ediciones permanecen bloqueadas por falta de medios y validación.

| Edición | Medio identificado | Perfil admitido | Estado |
|---|---|---|---|
| Workstation | NT4ALIVE SP6 inglesa, hash conocido | nt4-v25 | Construcción de imagen verificada en la primera entrega |
| Server | Pendiente | Ninguno | Pendiente de medios y validación |
| Server Enterprise Edition | Pendiente | Ninguno | Pendiente de medios y validación |
| Terminal Server Edition | Pendiente | Ninguno | Pendiente de medios y validación |

Cada edición nueva necesita su medio de instalación y sus medios complementarios si corresponden a la edición concreta. Registrar versión, idioma, Service Pack, tamaños, SHA-256, inventarios y variantes UP/MP antes de decidir qué se reutiliza. No basta con cambiar el nombre del disco, sus hashes esperados o el identificador del perfil de Workstation.

## Trabajo preparado para cuando estén los medios

1. Inventariar por lectura el medio y los namespaces, arranque, componentes comprimidos y archivos de Setup. No iniciar ni instalar automáticamente el sistema.
2. Identificar la edición por evidencia propia del medio y sus componentes. No convertir una edición modificando sus claves de producto o suite.
3. Comparar componentes expandidos con el corpus de Workstation por hashes y por contratos. Una coincidencia de nombres no demuestra coincidencia de bytes o de comportamiento.
4. Auditar los componentes distintos, las instrucciones incompatibles activas, la selección por CPU y los contratos de atomicidad, FLAGS, permisos, memoria, interrupciones y recuperación. Mantener UP y MP separados.
5. Preparar el instalador correspondiente con sus tamaños, referencias, variantes y archivos complementarios. Enterprise necesita revisión de sus componentes/servicios adicionales; Terminal Server requiere pruebas propias de sesiones y aislamiento. No se promete su funcionamiento sobre el 386 por haber preparado esta interfaz.
6. Construir y validar un candidato en una copia privada. Generar un delta independiente que dependa de la ISO de esa edición y cuyo resultado tenga un hash aceptado. Nunca enlazar Enterprise o Terminal Server al delta de Workstation.
7. Admitir el perfil solo tras sus controles funcionales y de recuperación, comprobación de imagen y pruebas autorizadas de instalación/arranque y servicios correspondientes. Conservar negativos, fuentes, certificados y posibilidad de restaurar.

`profiles/editions.json` separa el estado de disponibilidad del perfil de parche. Un estado pendiente exige `profile: null`; el motor lo rechaza antes de acceder al origen. Un perfil admitido debe declarar su propia edición, que se contrasta con el selector. Las pruebas incluyen un intento de enlazar Enterprise al perfil de Workstation y comprueban su rechazo.

## Referencia de identificación

El artículo histórico de Microsoft KB152078 distingue las suites Enterprise y Terminal Server y advierte contra cambiar su identidad. Se usa como referencia de investigación, sin modificar el registro de ningún sistema. Copia archivada: https://jeffpar.github.io/kbarchive/kb/152/Q152078/.

Esta preparación no descarga medios, no añade claves de producto, no convierte ediciones, no amplía el soporte de los binarios actuales y no publica nada en GitHub. La primera entrega, sus recursos privados y su ISO siguen intactos.
