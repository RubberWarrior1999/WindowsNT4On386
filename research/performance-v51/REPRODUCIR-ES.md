# Reproducción de NT4 Performance v51

Trabajar en `C:\Users\user\Downloads\nt4-386-audit`. Mantener v49/v50 y los nombres de cohortes existentes
inmutables. `--name` nuevo es obligatorio para otra ejecución. No regenerar medios
históricos ni descargar instalaciones. Reserva25GB, congelar grandes salidas
bajo35GB, presupuesto propio autorizado10GB; una VM propia a la vez.

## Verificaciones sin arrancar Windows

```powershell
Set-Location 'C:\Users\user\Downloads\nt4-386-audit'
python validate_performance_v51.py
python seal_performance_v51.py verify
python replay_SMT_v51_r2.py reproducir-r1
```

El replay usa una etiqueta nueva y conserva SAT/UNKNOWN. No sobrescribir
SMT-fresh-replay.json con mediciones de duración nuevas. El manifest del sello
permite verificar datos comprimidos sin descomprimir/copiar discos. Los recibos
posteriores se verifican también cuando existen.

## Nueva repetición funcional de GDI

```powershell
python run_guest_v51_r9.py --name GDI-debug-repro-r1 --lab GDI-actual-debug-lab-r1 --journal V51DBG.BIN --display s3 --observer v49 --files GDI-alias-files.json --watch-diagnostic --seconds 900
python analyze_GDI_actual_debug_v51.py GDI-debug-repro-r1
```

Usar ejecución autorizada de escritorio privado si el sandbox devuelve WinError5;
no modificar ACL ni operar el escritorio del usuario. El runner baja prioridad;
las normalizaciones de esta sesión están restringidas a sus cohortes declaradas.
No reutilizar un nombre existente. La ROM se lee desde la biblioteca v50; los tres
RAW nuevos se crean dispersos y se verifican completos. Canonical GDI está excluido.

## Interpretación de los experimentos conservados

- AddRef-timing-periodic386-r2 reutilizó la preparación nunca arrancada de r1;
  su VM está en la carpeta r1. Después del ensayo sus discos ya no son el estado
  inicial. El segundo arranque quiet usa otra copia; los hashes iniciales sí se
  compararon antes de ejecutar. La recuperación de metadata quiet está registrada.
- SHELL-lifecycle386-r1 conserva el error de rutas C:; r2 usa D:\WINNT real.
- GDI-contract386-r1 contiene8 pares API antes del HDC0 original y el error de
  TF no rearmado. R2 corrige misma dirección/clasificación de fallos, pero aún
  conserva8 errores de TF. Sólo GDI-actual-debug386-r1 rearma TF y pasa36 pasos.
- DD-IME386-r1 se analiza con analyze_DD_IME_v51.py y
  analyze_combined_profile_v51_r2.py; el primer analizador de perfil conserva
  KeyError de esquema y no publicó un perfil falso.
- StreetChaves386-r1 quedó incompleto al preparar CAB; no contiene capturas del
  juego. StreetChaves486-r1 instala/verifica355 miembros y conserva diálogo/UI/BMP.
  Captura primaria es logon, no gameplay. Fuente original intacta.
- StreetChaves-preinstalled-lab-r1 y run_guest_v51_r10.py están **sólo preparados**.
  Exigen seed propio cerrado,355 hashes y SHA del disco. No ejecutarlos como si
  hubiese compatibilidad386 confirmada ni saltarse el requisito del programa.

Los negativos están incluidos en el sello. No convertir validación de paqueteRF,
controlROM, relación normalSMT o ceros de perfil en certificados globales.
