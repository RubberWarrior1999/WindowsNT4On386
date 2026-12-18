# Restauración de discos antiguos de WfW 3.11/286 y NT 4

Los respaldos y certificados de esta pasada están en C:/Users/user/Downloads/LIMPIEZA-WFW-NT4-ADICIONAL-20261215. El restaurador cleanup_wfw_nt4_extra_20261215.py está en C:/Users/user/Downloads. Mantener estos archivos externos junto con el proyecto cuando se archive o traslade. PROJECT-DEPENDENCIES.json identifica los componentes imprescindibles.

Esta limpieza adicional conserva las versiones recientes, originales, referencias, paquetes de evidencia y checkpoints. Se retiran únicamente los archivos enumerados en FILES.json que tengan un asiento en DELETED.jsonl. plan.json explica la selección y KEPT.json identifica los archivos conservados con sus hashes iniciales.

RESPALDO-CAS.zip guarda los discos por bloques de hasta 1 MiB, compartidos cuando sus bytes son idénticos. Los bloques completamente nulos se representan en el índice y se reconstruyen con ceros. FILES.json conserva el orden de los bloques, la ruta original, tamaño, fecha y SHA-256 completo de cada disco. BACKUP-VERIFIED.json identifica el ZIP y el índice. La verificación lee cada bloque y reconstruye por flujo cada imagen completa antes de admitir su retirada.

CONFIG-NVR.zip contiene las configuraciones y NVR encontradas junto a los discos seleccionados. CONFIG-NVR-VERIFIED.json identifica el archivo y cada entrada. Se conservan también las fuentes, logs, capturas, contratos, resultados negativos y restauradores históricos en los proyectos. Para volver a una revisión completa hay que consultar además su checkpoint de código y dependencias.

Los índices de retención anteriores describen su fecha. Esta pasada sustituye la selección de medios recientes para los archivos ahora retirados. Si un verificador histórico exige una imagen ausente, restaurar esa imagen exacta antes de ejecutarlo, conservando sus expectativas originales. Los certificados anteriores no se reclasifican.

## Recuperar un disco

Cerrar las máquinas del proyecto. Desde C:/Users/user/Downloads ejecutar primero la vista previa del archivo elegido

    python -B cleanup_wfw_nt4_extra_20261215.py restore --path "nt4-386-audit\vm\arith-v23-maxperf30-r2-386\disk-cas-lab.img"

Añadir --apply para recuperar en la ruta original. Se valida el ZIP y su índice, cada bloque y el SHA completo del disco, además de releer el archivo reconstruido. Una imagen existente divergente provoca un rechazo. El archivo temporal propio se publica sólo después de verificarlo. En Windows se usa un renombrado atómico que rechaza destinos existentes. Si queda un temporal tras una interrupción, sólo se reutiliza tras comprobar tamaño y hash completos. En NTFS se reconstruyen los bloques nulos como huecos dispersos y se conserva la longitud lógica. Se exige espacio para el tamaño lógico y la reserva del proyecto, 512 MiB para WfW y 25 GiB para NT 4.

En WfW sigue vigente el CAP acumulado de restauración de 15 GiB. Para --apply es obligatorio añadir --restored-total NUMERO con el total reconciliado de su libro original y todos los diarios de restauración posteriores. El comando comprueba que ese total más la nueva extracción no exceda el CAP y registra el dato en RESTORES.jsonl. Incluir también los 1.474.560 bytes de muestra que la primera limpieza de esta conversación extrajo para WfW. La segunda limpieza compara el recorrido completo de una imagen de cada proyecto en RAM, sin nuevas extracciones a disco de WfW. No ampliar el CAP ni reconstruir masivamente discos sin reconciliar el presupuesto.

## Recuperar configuración y NVR

Para extraer las configuraciones disponibles de ese caso a una carpeta nueva dentro de Descargas

    python -B cleanup_wfw_nt4_extra_20261215.py configs --path "nt4-386-audit\vm\arith-v23-maxperf30-r2-386\disk-cas-lab.img" --output "C:/Users/user/Downloads/Configuracion-recuperada-NUEVA"

El destino debe ser nuevo. Para configuraciones de WfW también es obligatorio --restored-total NUMERO dentro del CAP15 GiB. Las extracciones de configuración se registran igualmente en RESTORES.jsonl. Se verifican el archivo de configuración y los hashes de cada entrada. Los cfg originales contienen rutas históricas. Antes de arrancar, preparar una copia de ejecución que apunte al disco restaurado y a la ISO vigente, conservando la placa, CPU, memoria, geometría y NVR del ensayo. Los archivos de configuración del caso se pueden conservar en sus ubicaciones originales y comprobar contra este respaldo antes de usarlos.

La identidad de los bytes restaurados no equivale a certificar el arranque, estabilidad o funcionalidad de Windows. Conservar los alcances positivos, negativos e incompletos de las sesiones originales. Esta limpieza no reanuda ventanas vencidas ni cambia contratos Strict/Performance, VMGuard o verificadores.

## Conservación de los respaldos

Mantener RESPALDO-CAS.zip, FILES.json, BACKUP-VERIFIED.json, CONFIG-NVR.zip, CONFIG-NVR-VERIFIED.json, los diarios de eliminación y restauración, KEPT.json, plan.json y el script cleanup_wfw_nt4_extra_20261215.py situado en Descargas. SELLO.json registra sus hashes de entrega. No eliminar los respaldos anteriores de LIMPIEZA-DISCOS-20261215 y LIMPIEZA-DISCOS-GRANDES-20261215, que cubren otras imágenes.

CATALOGO.csv permite buscar las imágenes retiradas por proyecto y nombre del ensayo. Incluye rutas, tamaños y hashes. El resultado funcional de cada ensayo se consulta en sus contratos e informes originales, que se conservan.
