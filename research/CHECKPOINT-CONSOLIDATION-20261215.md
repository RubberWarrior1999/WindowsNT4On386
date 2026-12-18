# Recuperación de checkpoints: Windows 3.11/286 y NT 4

Este mantenimiento conserva exactamente los bytes, SHA-256 y fecha de modificación de 167 manifiestos históricos A5 de WfW y seis ZIP de versiones anteriores de NT 4. La selección congelada está en PLAN.json y las claves exactas en CATALOG.csv. Se conservan en su ubicación original 130 manifiestos esenciales, los 210 archivos de referencias nativas, todos los objetos originales y complementos terminales de WfW; en NT 4 se mantienen v20 y todos los deltas de discos.

La certificación de este almacén corresponde a identidad de almacenamiento. Los resultados negativos, incompletos y aceptados de cada investigación mantienen sus estados originales. No se inició ninguna VM ni se renovaron ventanas de investigación.

## Elementos que deben conservarse juntos

- Ambas carpetas originales y WFW-NT4-CHECKPOINT-CAS-20261215.
- Todos los packs, index.sqlite, su copia consistente index.backup.sqlite y los índices portables OBJECTS.jsonl.gz y RECIPES.jsonl.gz.
- En WfW: checkpoint-store/objects completo y sus manifiestos esenciales, referencias .ref.json, deltas y complementos terminales. **Este segundo almacén comprime manifiestos; no reemplaza los objetos originales que contienen las fuentes y datos.**
- En NT 4: las bases y deltas originales de discos y los archivos de sus recibos. Recuperar un paquete de versión no equivale a reconstruir una VM completa.
- Los respaldos de medios de las limpiezas anteriores: LIMPIEZA-DISCOS-20261215, LIMPIEZA-DISCOS-GRANDES-20261215 y LIMPIEZA-WFW-NT4-ADICIONAL-20261215, con sus guías, sellos, configuraciones y NVR.

El tamaño neto considera todo el nuevo almacén, sus herramientas, metadatos y las restauraciones de prueba. Trasladar datos fuera de una carpeta no se contabiliza por sí solo como ahorro.

## Verificar y elegir una versión

Desde Descargas, usar exclusivamente manage.py como interfaz del almacén. storage_core.py y portable_reader.py son componentes conservados por procedencia, no las interfaces de los laboratorios originales.

    python -B WFW-NT4-CHECKPOINT-CAS-20261215/manage.py inspect --name "CLAVE_EXACTA_DEL_CATALOGO"

El comando reconstruye el flujo y verifica su SHA-256 sin materializar archivos. Ejemplo:

    python -B WFW-NT4-CHECKPOINT-CAS-20261215/manage.py inspect --name "nt4-386-audit/NT4-386-v14-patch-and-documentation.zip"

Elegir el estado mediante los resultados y contratos históricos; el archivo más reciente no implica un experimento aceptado. Los índices y recetas conservan la representación exacta original, incluidos espacios y codificación de los manifiestos y todos los encabezados y bytes comprimidos de los ZIP.

## Restaurar un contenedor o manifiesto

Para revisar la operación sin escribir:

    python -B WFW-NT4-CHECKPOINT-CAS-20261215/manage.py recover --name "CLAVE_EXACTA_DEL_CATALOGO" --output "C:/Users/user/Downloads/RECUPERACION-PRIVADA/archivo.json"

Añadir --apply para crear el archivo. El destino debe ser nuevo y estar dentro del directorio común de los proyectos. No se sobrescriben divergencias. Se escribe un temporal, se comprueban longitud y SHA-256 mediante lectura de vuelta y se publica conservando la fecha original. Las operaciones se registran en RESTORATIONS.jsonl. Realizar una sola recuperación a la vez y conciliar temporales si ocurre una interrupción.

Se mantiene una reserva de 25 GiB libres, comprobada antes de escribir el contenedor. El modo de vista previa informa su tamaño. Los límites originales de cada laboratorio y sus comprobaciones siguen aplicándose a la materialización de fuentes, imágenes, discos y ejecución. Esta interfaz recupera únicamente un contenedor del catálogo: no extrae sus miembros, materializa una VM ni modifica los presupuestos o verificadores originales.

Para utilizar un manifiesto WfW retirado con las herramientas originales, recuperarlo primero a su ruta original ausente en checkpoint-store/checkpoints. Verificar su SHA y, después, seguir RESTORE-CHECKPOINTS.md y el restaurador original, con su selección, validación de objetos, dependencias, capacidad y conservación de divergencias. Los manifiestos y referencias necesarios por los lectores actuales permanecen disponibles sin esta operación.

Para NT 4, recuperar el ZIP de versión elegido en una carpeta privada y verificarlo antes de usar sus fuentes. Para reconstruir un estado de discos, seguir el recibo y la cadena de bases/deltas originales de esa corrida; esos deltas no se retiraron. Si algún medio fue retirado en una limpieza anterior, obtenerlo de su RESPALDO correspondiente.

## Integridad y cierre

La copia completa se verificó antes de retirar cada original. El lector independiente reconstruye los 173 flujos desde índices portables y packs, sin recetas SQLite. También comprueba los CRC de todos los miembros de los seis ZIP. NEGATIVE-CONTROLS.json conserva los rechazos de receta alterada, bloque ausente y sobrescritura.

SEAL.json y EVIDENCE-INDEX.json fijan la entrega; RESULTADO.md y DELIVERY-VERIFIED.json registran los resultados reales. Las pruebas de restauración y de los lectores originales se documentan separadamente. Mantener los registros de restauraciones posteriores, separados del historial sellado. No reabrir para escritura el almacén tras su sellado.

    python -B WFW-NT4-CHECKPOINT-CAS-20261215/close.py verify

Los índices portables permiten reconstruir cada contenedor independientemente de SQLite. OBJECTS.jsonl.gz identifica SHA-256, longitud original, pack, offset, longitud almacenada y codec (0: directo; 1: zlib). RECIPES.jsonl.gz contiene por archivo su SHA-256 original, tamaño, mtime y receta: Base64 de una secuencia de hashes binarios de 32 bytes comprimida con zlib. Verificar el SHA de la receta descomprimida, descomprimir y validar cada bloque y concatenarlo en orden; el resultado debe tener el tamaño y SHA-256 originales. Nunca regenerar o reformatear el JSON ni recomprimir los miembros del ZIP para intentar reproducir sus bytes.

La copia index.backup.sqlite corresponde a las recetas verificadas antes de retirar los originales; su estado de captura puede ser verified mientras el índice operacional final registra retired. Ambos conservan las mismas identidades y datos. PRESERVED-METADATA.zip contiene copias exactas de los documentos anteriores, recibos, lectores protegidos y referencias, y se verifica en el sello.
