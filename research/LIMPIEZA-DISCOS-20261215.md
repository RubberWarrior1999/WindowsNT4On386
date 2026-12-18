# Recuperación de discos de prueba

La limpieza autorizada del 15 de diciembre de 2026 retiró únicamente medios de prueba antiguos con respaldo comprimido y SHA-256 verificados. Se conserva la versión más reciente por serie identificada. Las series distinguen CPU, modo y ruta de prueba. Los originales, las referencias y los checkpoints se conservaron. Los VHD que sirven como base de otros discos permanecen disponibles.

La documentación y los respaldos están en C:/Users/user/Downloads/LIMPIEZA-DISCOS-20261215 y C:/Users/user/Downloads/LIMPIEZA-DISCOS-GRANDES-20261215. Los manifiestos plan.json, LATEST-KEPT.json, BACKUP-VERIFIED.json y los diarios DELETED registran las rutas exactas y los hashes. Un archivo incluido en el respaldo puede haber sido conservado por una dependencia. Los diarios DELETED son la autoridad de lo retirado.

Desde C:/Users/user/Downloads, consultar primero la vista previa con

    python -B cleanup_media_20261215.py restore --project nt4-386-audit
    python -B cleanup_media_20261215.py restore --large --project nt4-386-audit

Para recuperar los archivos ausentes en sus rutas originales, añadir --apply a cada comando. El restaurador comprueba el SHA-256 del archivo de respaldo y de cada objeto, conserva la fecha de modificación y rechaza sobrescribir un archivo divergente. Cerrar la VM del proyecto antes de restaurar. Consultar los límites de almacenamiento y restauración vigentes del proyecto antes de una restauración masiva. El registro RESTORES.jsonl contabiliza cada operación.

Para reproducir un experimento antiguo, restaurar primero los medios del proyecto y luego ejecutar sus verificadores originales con sus contratos y referencias históricas. Un verificador que exija un medio retirado necesita esa restauración. La limpieza no modifica los verificadores ni convierte un cierre incompleto en completo. Recuperar discos no revierte por sí mismo cambios posteriores en el código, los contratos o la configuración. Para regresar a una revisión completa hay que utilizar además su checkpoint y las dependencias declaradas en su manifiesto.

Se probó una extracción real por proyecto presente en cada respaldo y se comparó byte a byte con el original antes de su eliminación. RESTORE-TEST.json registra las muestras y su tamaño. Las muestras pequeñas se conservan en PRUEBA-RESTAURACION. Las muestras grandes se retiraron después de verificar su SHA-256 y se registraron en VERIFIED-SAMPLES-RETIRED.json para recuperar ese espacio temporal.
