"""Publish an auditable negative/partial continuation; never force admission."""
from v54_common import *
from storage_v50 import physical
from datetime import datetime,timezone
from inspect_installed_boot import FAT16
import zipfile

COHORTS=['native-contract-profile386-r1','native-caller-binding386-r1',
         'api-one-site386-r1','api-second-site386-r1']

def main():
    assert not LOCK.exists() and not (OUT/'active-vm.lock').exists()
    assert read(OUT/'inheritance-verification.json')['passed']
    assert read(OUT/'owned-completion-verification.json')['passed']
    profile=read(OUT/'native-contract-frequency-analysis.json')
    bounded=read(OUT/'bounded-consumer-closure.json')
    trials=[read(OUT/(n+'-analysis.json')) for n in COHORTS[2:]]
    assert all(t['passed_integrity'] and not t['confirmed_API_saving'] for t in trials)
    assert all(not t['primary_per_boot_gate_passed'] for t in trials), 'Passing trials require the predeclared confirmation before this negative closure'
    checkpoints=[]
    for name in COHORTS:
        result=read(OUT/(name+'-result.json'))
        assert result['diagnostic_completed']
        cp=read(OUT/(name+'-compact-checkpoint.json'))
        archive=ROOT/cp['archive'];assert cp['passed'] and sha(archive)==cp['archive_sha256']
        with zipfile.ZipFile(archive) as z:assert z.testzip() is None
        checkpoints.append(dict(cohort=name,archive=cp['archive'],bytes=cp['archive_bytes'],sha256=cp['archive_sha256'],
            full_stream_SHA256_and_CRC_verified=True))
    fs=FAT16(WORK/'disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    shared=read(OUT/'shared-methodology-receipt.json');shared_path=Path(shared['path'])
    assert sha(shared_path)==shared['sha256']
    before=read(OUT/'resume-verification.json')['storage'];storage=budget()
    # Charge shared-file allocation and a metadata allowance separately; do not
    # attribute changes in global SSD free space to this project.
    shared_bytes=physical(shared_path);margin=1_000_000
    total=storage['combined_bound']+shared_bytes+margin
    baseline=before['combined_bound']-before['estimate']
    additional=total-baseline
    assert total<15_000_000_000 and storage['free_bytes']>=25_000_000_000
    emit('continuation-storage-bound.json',dict(**storage,shared_methodology_physical_bytes=shared_bytes,
        report_receipt_snapshot_margin_bytes=margin,baseline_at_resume_without_estimate_bytes=baseline,
        additional_conservative_bound_since_resume_bytes=additional,
        combined_conservative_bound_including_closure_bytes=total,
        global_free_space_change_not_attributed_to_project=True,full_duplicate_disks_created=0))
    for site,trial in zip([0x1b14a,0x1b17c],trials):
        previous=read(OUT/f'individual-admission-{site:x}.json')
        pending=[p for p in previous['pending'] if not p.startswith('Individual API')]
        pending.append('Individual public-API benefit unconfirmed: predeclared A/A precision gate failed')
        emit(f'individual-admission-{site:x}-r2.json',dict(site=site,status='NOT_ADMITTED',
            previous_assessment_sha256=sha(OUT/f'individual-admission-{site:x}.json'),
            closed=previous['closed']+bounded['newly_closed'],pending=pending,
            API_trial_integrity_passed=True,API_trial_precision_passed=False,
            system_DDRAW_sha256=digest,experimental_system_image_created=False,
            process_COW_trial_is_not_system_integration=True))
    def cell(t):return next(c for c in t['cells'] if c['primary'])
    timing='\n'.join('| '+f"0x{t['site']:X}"+' | '+f"{cell(t)['median_saving_cycles']:.4f}"+' | '+f"[{cell(t)['bootstrap95'][0]:.4f}, {cell(t)['bootstrap95'][1]:.4f}]"+' | '+f"{cell(t)['AA_absolute_p95']:.4f}"+' | '+f"{100*cell(t)['positive_fraction']:.2f}%"+' | No |' for t in trials)
    frequencies='\n'.join(f"| 0x{r['RVA']:X} | {r['total_retired']} |" for r in profile['sites'] if r['RVA'] not in [0x1b14a,0x1b17c])
    report=f'''# NT4 Performance-R53 — continuación DDRAW, 2026-12-09

**No se admitió ni integró un parche de sistema.** Se cerraron obligaciones
acotadas de argumentos nativos y consumidores del sufijo; los dos ensayos
individuales de API conservaron píxeles/padding pero fallaron la precisión A/A.
Los consumidores necesarios todavía desconocidos bloquean la admisión bajo el
contrato vigente. Strict, ISO v25 y DDRAW.DLL canónico siguen intactos.

## 1. Obligaciones cerradas de 0x1B14A y 0x1B17C

Se reutilizaron las pruebas de ocho GPR/seis flags, depuración, fallos de memoria
propia, 432 Blt, 993.600 bytes y concurrencia; no se repitieron. Ocho observaciones
nuevas enlazaron ambos sitios con cabeceras DIB de 24 bits, buffers y cadena real
de Blt para 17×13 y 41×17. Se mantuvo una referencia a la superficie. La igualdad
numérica con un puntero de Lock anterior no extiende su préstamo tras Unlock.

La copia HEL de inicialización identificada mueve 64 bytes de datos de callbacks,
no una plantilla de instrucciones. El sufijo desde cada sitio tiene sólo una
llamada, al ayudante 0x1CB4E; sus 193 instrucciones no contienen llamadas ni saltos
indirectos. Sus accesos explícitos usan pila o registros de píxeles. Las ventanas
no se solapan con reubicaciones ni exportaciones. Esto no demuestra ausencia de
alias de código para argumentos arbitrarios ni cierra todos los consumidores.

## 2. Admisión individual

Ambos: **NOT_ADMITTED**. Faltan clasificar todos los consumidores necesarios del
dominio de despliegue, cerrar inicialización/actualización y alias de las tablas
mutables de callbacks, y completar el dominio de recuperación del proveedor.
Además, el beneficio individual de API no quedó certificado. Ver
`individual-admission-1b14a-r2.json` y `individual-admission-1b17c-r2.json`.
No se reclasificó un consumidor necesario como mero lector intencional.

## 3. Integración experimental

Ninguna sustitución de DLL del sistema ni nueva ISO. Cada prueba temporal cambió
sólo tres bytes en la copia privada del proceso y mantuvo el otro sitio original;
restauró los bytes al terminar. Esta evaluación COW no es integración de sistema.
El archivo de disco conserva SHA-256 `{digest}`.

## 4. Rendimiento de la API pública

768 muestras nuevas: 384 por sitio, en arranques separados. Dominio: Blt nativo
emulation-only, superficie de sistema 24 bpp de 17×13, copia solapada de 14×10,
prioridad HIGH/HIGHEST, bloques 64 y 1024; AA-original, AA-candidato, ABBA y BAAB.
Lock/Unlock, preparación y oráculo quedaron fuera del intervalo. Sin breakpoints
de frecuencia. Todos los HRESULT, píxeles y padding de estas muestras pasaron.

Caso primario N=1024; unidades: ciclos del modelo Am386DX-40 por llamada:

| Sitio individual | Mediana A−B | Bootstrap95 | A/A absoluto p95 | Grupos positivos | Pasa |
|---|---:|---|---:|---:|---|
{timing}

El criterio predeclarado exige A/A p95 menor que la mitad de la mediana A−B,
además de mediana y límite inferior mayores de un ciclo y al menos 90% de grupos
positivos. **No hay ahorro confirmado de API**. No se descartaron extremos ni
se cambió el criterio para aprobar. No se inició un segundo arranque confirmatorio
de una cohorte que había fallado. N=64 se conserva como caso secundario.
La captura fue la funcional periódica existente; no se la presenta como captura
silenciosa ni se ha demostrado que sea la causa de la dispersión temporal.

El ahorro histórico combinado de 35,6876 y 36,2651 ciclos permanece válido sólo
para su componente: raster propio 4×4, solapamiento de un píxel, bloques de 16.384,
768 muestras aceptadas, HIGH/HIGHEST. Las 1.152 muestras piloto fallidas también
se conservan. Ese resultado no se atribuye a cada sitio ni a la API completa.

## 5. Frecuencia de las otras 14 ventanas

Contadores de instrucciones retiradas, no tiempos. Cuatro tamaños (17×13, 41×17,
65×21, 97×49), solapamientos en varias direcciones, claves de color, relleno,
conversión y presentación. Se retuvieron los casos no soportados.

| RVA | Ejecuciones retiradas |
|---|---:|
{frequencies}

Los sitios prioritarios registraron ocho cada uno; total conjunto de los 16:
36. Un cero es propio de esta carga, no una prueba de inalcanzabilidad. No se
generaron trazas por instrucción extensas ni se exploraron nuevas ventanas.

## 6. Candidatos adicionales rentables

Ninguno tiene rentabilidad individual demostrada. Se seleccionaron como máximo
tres: 0x1B1B4 (8), 0x1B1C9 (8) y 0x1B2A5 (2), todos con relación aritmética local
previa y sustitución de longitud exacta sin nuevos accesos de datos/pila en su
ventana. 0x1B30A empató con dos ejecuciones y quedó fuera de la selección.
La frecuencia sirve para priorizar; no permite sumar ahorros ni integrar.

## 7. Contratos de superficies nativas

Se observaron caps offscreen/system-memory, retención AddRef=2, liberaciones 1/0,
IsLost=S_OK, pitch positivo y acceso a píxeles únicamente entre Lock/Unlock.
Se verificaron 24 operaciones nuevas y {profile['checked_payload_and_padding_bytes']:,} bytes de payload/padding.
Ocho intentos con clave de destino devolvieron DDERR_NOCOLORKEYHW (0x887600DC).
Conversión 32→24: E_NOTIMPL (0x80004001). Unlock duplicado: DDERR_NOTLOCKED
(0x88760248), sin alterar protecciones. Son resultados negativos conservados.

El contrato [Lock](https://learn.microsoft.com/en-us/previous-versions/ms785091(v=vs.85)) /
[Unlock](https://learn.microsoft.com/en-us/previous-versions/ms785098(v=vs.85))
delimita el préstamo del puntero. La referencia al objeto no sustituye ese
préstamo. [Restore](https://learn.microsoft.com/en-us/previous-versions/ms785093(v=vs.85))
recrea memoria perdida; estas pruebas no certifican pérdida/reasignación real,
reintento de fallos del proveedor ni recuperación de sus permisos.

Se preservan error 87 y DDSD_LPSURFACE ignorado. La relación aritmética sin nuevos
accesos permite una composición condicional en el sufijo común; no reemplaza la
prueba pendiente de propiedad/consumidores ni equivale a inyectar un fallo nativo.
Presentación: BitBlt=TRUE, ventana visible pero no foreground y 0/221 píxeles
coincidentes en las comprobaciones; **presentación efectiva no verificada**.
No se atribuye una causa no demostrada ni se deduce aceleración visible.

## 8. Apagado, reinicio y persistencia optimizados

No certificados: no existe una variante de sistema admitida. Los cuatro checkpoints
guardan el estado diagnóstico privado con reconstrucción SHA-256 completa y CRC.
Un delta cerrado no certifica apagado nativo, reinicio o integridad de una variante
optimizada. La campaña funcional de escritorio, almacenamiento y concurrencia
de esa variante sigue condicionada a la admisión.

## 9. Conocimientos compartidos

Metodología publicada para Windows 9x y Windows 2000 en
`{shared_path}`: equivalencia/flags, conteo agregado, préstamo de buffers, oráculos,
A/A y A/B, costos por nivel y criterios individuales. Hash en
`shared-methodology-receipt.json`. No se trasladaron offsets, binarios,
certificados ni ahorros; no se iniciaron sus VMs o coordinadores.

Exploración x87: cero instrucciones en la función conservada de 732 instrucciones.
No es una medida dinámica de todas las cargas gráficas ni excluye puntos costosos
en otras funciones. GDI32/PolyTextOutW y AddRef mantienen sus contraejemplos,
ahorro histórico y rechazo incondicional separados, sin repetir sus pruebas.
Street Chaves/DirectX 6 no recibió trabajo nuevo en NT4.

## 10. Almacenamiento y continuidad

Crecimiento conservador adicional desde la reanudación: **{additional/1e6:.2f} MB**,
incluyendo reserva de 1 MB para cierre. Cota conjunta: **{total/1e9:.4f} GB / 15 GB**.
Espacio global libre al medir: {storage['free_bytes']/1e9:.2f} GB; su variación no
se atribuye íntegramente a este proyecto. Reserva 25 GB y umbral 35 GB respetados.
Se reutilizó un juego de discos, sin duplicados completos. Cuatro deltas nuevos
suman {sum(c['bytes'] for c in checkpoints):,} bytes comprimidos.

Se volvieron a verificar los 19.483 caminos protegidos heredados y los 412 artefactos
del recibo R53, además de Strict/ISO v25. La verificación de archivos no repite
los experimentos aceptados. CURRENT-STATE e INTERRUPTIONS recogen la continuidad.
El último checkpoint de disco es `api-second-site386-r1-compact-checkpoint.json`.
Para reanudar, verificar primero el recibo de esta fecha y ese delta. El preparador
inicial `prepare_continuation_v54.py` espera el antiguo estado v53 de entrada y no
debe ejecutarse como restaurador del nuevo checkpoint. Mantener el lock compartido
`performance-v53/active-vm.lock` antes de preparar o arrancar los discos de trabajo.

## Próximo punto verificable

1. Cerrar los escritores/alias de callbacks HEL y copias por dispositivo en un
   dominio explícito, incluyendo consumidores externos necesarios. No basta contar
   referencias literales ni observar un target estable.
2. Completar la justificación de vida útil/recuperación del proveedor sin cambiar
   sus protecciones. Conservar los fallos y errores existentes como restricciones.
3. Diseñar una medición de API con una precisión demostrable frente al efecto,
   sólo si hay un cambio material de método; conservar ambos pilotos fallidos.
4. Únicamente después de la admisión: una modificación privada individual y su
   identidad, estabilidad, concurrencia, apagado nativo, reinicio y persistencia.

No se amplió el contrato para conseguir un resultado positivo. El objetivo de la
primera optimización de sistema admitida e integrada **sigue pendiente**.
'''
    report_path=OUT/'INFORME-CONTINUACION-DDRAW-20261209-ES.md';put(report_path,report.encode())
    state=ROOT/'CURRENT-STATE.md';state_text=state.read_text(encoding='utf-8')
    old='Verificación final de referencias heredadas en curso.'
    assert old in state_text
    c=cell(trials[1])
    state_text=state_text.replace(old, 'Terminó la verificación final de referencias heredadas, del recibo R53 y de la ISO v25.\nNo hay una variante de sistema admitida ni integrada.')
    state_text=state_text.replace('## Punto de reanudación verificado',f'''El segundo sitio produjo mediana A−B {c['median_saving_cycles']:.4f} ciclos en
N=1024, A/A p95 {c['AA_absolute_p95']:.4f}; no hay ahorro API confirmado para ninguno.
Informe nuevo: `performance-v54/INFORME-CONTINUACION-DDRAW-20261209-ES.md`.
La primera admisión/integración sigue pendiente por los consumidores, callbacks
y recuperación nativa que constan en las evaluaciones individuales r2.

## Punto de reanudación verificado''',1)
    state.write_text(state_text,encoding='utf-8')
    interruptions=ROOT/'INTERRUPTIONS.md';it=interruptions.read_text(encoding='utf-8')
    marker='## Cierre verificable de la continuación 2026-12-09'
    assert marker not in it
    it=it.replace('## Historial observado',f'''{marker}

Se recuperó el resultado de la cohorte 1B14A después de la compactación del
contexto del chat, sin reiniciar su proceso ni repetir el ensayo. Después se
midió 1B17C de forma independiente. Ambas cohortes terminaron correctamente pero
fallaron la precisión A/A. No hubo reintentos por una restricción de seguridad.
Una consulta de inventario CIM devolvió recurso no disponible y no se repitió;
el cierre se comprobó con consultas de sólo lectura a los PID propios conocidos.
No se alteraron protecciones de buffers del proveedor. Último checkpoint válido:
`performance-v54/api-second-site386-r1-compact-checkpoint.json`, reconstrucción
SHA-256 completa y CRC verificados. No queda una VM propia activa. La admisión
de sistema sigue pendiente; ver el informe del 2026-12-09 y CURRENT-STATE.md.

## Historial observado''',1)
    interruptions.write_text(it,encoding='utf-8')
    for name in ['CURRENT-STATE.md','INTERRUPTIONS.md']:
        put(OUT/'continuation-20261209'/name,(ROOT/name).read_bytes())
    rows=[];paths=[p for p in OUT.rglob('*') if p.is_file()]
    paths += [p for p in ROOT.glob('*v54*') if p.is_file()]
    for path in sorted(set(paths)):
        rows.append(dict(path=str(path.relative_to(ROOT)),bytes=path.stat().st_size,sha256=sha(path)))
    receipt=OUT/'DDRAW-CONTINUATION-20261209-RECEIPT.json'
    emit(receipt.name,dict(date_UTC=datetime.now(timezone.utc).isoformat(),
        parent_receipt_sha256=sha(ROOT/'performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json'),
        report_sha256=sha(report_path),artifacts=rows,checkpoints=checkpoints,
        shared_methodology=shared,system_admission=False,system_integration=False,
        objective_achieved=False,Strict_ISO_v25_unchanged=True,one_VM_at_a_time=True,
        no_owned_VM_active_at_receipt=True,mutable_working_disks_excluded_from_seal=True))
    for row in rows:assert sha(ROOT/row['path'])==row['sha256'],row['path']
    emit('DDRAW-CONTINUATION-20261209-VERIFIED.json',dict(passed=True,receipt_sha256=sha(receipt),
        artifacts_verified=len(rows),report_sha256=sha(report_path),
        evidence_integrity_not_system_admission=True))
    final_storage=budget()
    assert final_storage['combined_bound']+shared_bytes<=total
    emit('storage-after-closure.json',dict(**final_storage,shared_methodology_physical_bytes=shared_bytes,
        combined_bound_with_shared_bytes=final_storage['combined_bound']+shared_bytes,
        within_reported_conservative_bound=True))
    print('Continuation sealed:',len(rows),'artifacts; system admission/integration remain pending',flush=True)

if __name__=='__main__':main()
