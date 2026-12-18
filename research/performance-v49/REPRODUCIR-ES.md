# Reproducción y conservación v49

La revisión usa publicaciones inmutables. No borre salidas para forzar una
coincidencia ni sobrescriba una cohorte anterior. Trabaje desde nt4-386-audit.

Para revisar los datos ya conservados, con las dependencias locales del proyecto:

    python analyze_consumers_v49.py
    python analyze_timing_v49.py
    python analyze_noise_v49.py
    python consumer_static_v49.py
    python entry_information_v49.py
    python validate_workloads_v49.py
    python validate_v49.py
    python document_v49.py
    python seal_v49.py

Los validadores leen discos FAT en modo rb; no arrancan ni modifican Windows.
No basta copiar los scripts: se necesitan los archivos de evidencia e imágenes
fuente indicados por hash. La cadena de preservación incluye el sello v48.
Las imágenes de disco de las VMs privadas no se empaquetan ni se incluyen en
el sello de archivos v49. Los snapshots RAM sí se sellan cuando están presentes.
Los discos originales protegidos siguen sujetos a su cadena histórica.

El paquete NT4-v49-RF-standalone.zip tiene su propio README-ES.md y SHA256.json.
Extraiga en una carpeta nueva y use su runner con un destino nuevo para otra
repetición RF. El ejecutable de 86Box se proporciona por separado según la
procedencia registrada. Se requiere acceso Windows para crear un escritorio
oculto y el proceso hijo; el sandbox puede negar ese permiso.

qualify_RF_v49.py creó y comprobó ese ZIP y guardó cuatro arranques nuevos en
RF-package-replay-r2. Reejecutarlo sobre esas salidas sólo las verifica; no
cuenta cuatro arranques adicionales. Para conservar una repetición adicional,
ejecute el runner independiente con otro --out y mantenga sus resultados.

No hay ISO v49 que regenerar. La ISO conservada es Windows NT 4.0 - 386 v25
boolean contexts experimental.iso. Los mecanismos históricos de regeneración
están en documentation/complete-2026-12-03 y media-cleanup-2026-12-05-v43.
