# Verificar el cierre v56 sin repetir las campañas

El recibo final y su SHA se publican al cerrar la ventana16:40:35UTC. Antes de ese
momento, el verificador debe fallar por ausencia del recibo; no fabrica un cierre.

Desde `C:\Users\user\Downloads\nt4-386-audit`, después del sellado:

```powershell
python -B verify_sealed_receipt_v56.py
```

Este comando sólo lee. Comprueba el SHA del recibo, su vínculo al checkpoint final,
los archivos inventariados y las copiasCAS del checkpoint. No resuelve teoremas,
inicia emuladores, ejecuta Windows, repitePIT, restaura imágenes o modifica archivos.
Una discrepancia actual se informa y produce salida1.

Si una sesión futura añadió notas legítimas a los tres documentos raíz de
continuidad, se pueden comprobar explícitamente las copias finales archivadas:

```powershell
python -B verify_sealed_receipt_v56.py --continuity-snapshots
```

La salida identifica cada documento cuya copia se utilizó. No declara que el
archivo actual sea idéntico ni permite cambios en otros artefactos. Ninguna de
estas verificaciones sustituye por sí misma un ancla externa de autenticidad o
una firma del proveedor; los hashes establecen la consistencia de esta evidencia.

## Estado de discos y reproducción científica

`closure-lineage.json` registra la reconstrucción completa de los tres flujos a
partir de la base inmutable y el ZIPdeltaCAS, suCRC, hashes y coincidencia conWORK.
El ZIP cerrado conserva su propio manifiesto. El verificador anterior no vuelve
a leer las imágenesRAW. SiWORK cambió después, no sobrescribirlo ni restaurarlo
automáticamente: comparar primero contra el último delta autorizado de esa sesión.

Los ejecutores de publicación v56 utilizan salidas inmutables; no relanzarlos sobre
un destino existente. Una revisión necesita otro nombre y un motivo técnico.
Las1.152muestrasPITv55,2.304v56, diez controlesCPU y bancosWindows aceptados están
conservados con semillas, fuentes y planes. No se repiten por rutina. El informe,
el ledger y los análisis distinguen dominios normales, componentes, guardas,
CPUemulada, Windows y rendimiento integrado.

Los paresNMI de misma-pila son abstractos. Antes de usarlos, leer
`native-NMI/ALCANCE-Y-CORRECCION-ES.md`: el vector2 real de esta NT4 selecciona una
puerta de tarea/TSS/HAL, sin entregaCPU certificada en v56. No sustituir esa ruta
por un manejador vacío supuesto.

El diagnóstico de pintura r3 no se ejecutó al cerrar su ventana. Sólo se retoma en
una nueva sesión autorizada; no se amplían los runners antiguos ni se duplican
coordinadores. El fallo del perfil global anterior permanece.

Para añadir continuidad, anexar bytes o abrir en modoappend; evitar reescribir todo
el documento con conversión automática de saltos de línea. Las versiones originales
deCURRENT-STATE eINTERRUPTIONS están conservadas exactamente en copias del recibo/CAS.
