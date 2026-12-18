# Resultado de la limpieza NT4

Se eliminaron 30 imágenes antiguas de prueba después de restaurarlas y verificar su SHA-256. Se conservaron la VM v43 B6 más reciente, la única ISO NT4 vigente y las bases/referencias necesarias para regenerar los medios.

- Tamaño lógico retirado: 6,712,565,760 bytes (6.25 GiB).
- Asignación NTFS retirada: 867,819,520 bytes.
- Paquete de recuperación y documentación: aproximadamente 18.33 MiB asignados.
- Ahorro físico neto estimado por asignación: 809.29 MiB (0.79 GiB). Los originales ya tenían compresión NTFS.
- Restauraciones verificadas antes de borrar: 30 discos y la ISO v25 completa.
- Referencias protegidas y evidencias v40–v43: verificadas y sin cambios.

No había ISO NT4 antigua adicional: se borraron cero ISO. Los otros proyectos permanecen fuera del ámbito. La diferencia de espacio libre global no se usa como ahorro exclusivo porque hay actividad concurrente en el volumen.

Las instrucciones y ejemplos están en [REGENERACION-ES.md](REGENERACION-ES.md). Los deltas dependen de las tres bases congeladas de `superopt-v35/workload-runtime/vm`, que se conservan intactas. Para volver a abrir herramientas que requieren un disco retirado, restaure primero su caso con `restore_images.py restore-vm`.
