"""Publish a bounded continuation receipt; never equate it with system admission."""
from v53_common import *
from storage_v53 import preflight
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_MEM,X86_OP_REG
from datetime import datetime,timezone
import ctypes as C

def main():
    assert not (OUT/'active-vm.lock').exists()
    receipt=OUT/'DDRAW-CONTINUATION-20261208-RECEIPT.json';assert not receipt.exists()
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[C.c_ulong,C.c_int,C.c_ulong];kernel.OpenProcess.restype=C.c_void_p
    kernel.GetExitCodeProcess.argtypes=[C.c_void_p,C.POINTER(C.c_ulong)]
    kernel.CloseHandle.argtypes=[C.c_void_p]
    ended_processes=[]
    for name in ['DDRAW-function-timing386-r1','DDRAW-function-timing386-r2',
        'DDRAW-concurrency386-r1','DDRAW-function-precision386-r1','DDRAW-function-precision386-r2']:
        pid=read(OUT/name/'reports/run/result.json')['pid'];handle=kernel.OpenProcess(0x1000,False,pid)
        if not handle:
            error=C.get_last_error();assert error==87,(name,pid,error)
            ended_processes.append(dict(cohort=name,PID=pid,no_process_for_PID=True,open_error=error))
        else:
            code=C.c_ulong()
            try:assert kernel.GetExitCodeProcess(handle,C.byref(code)) and code.value!=259,(name,pid)
            finally:kernel.CloseHandle(handle)
            ended_processes.append(dict(cohort=name,PID=pid,exited=True,exit_code=code.value))
    precision=read(OUT/'DDRAW-precision-decision.json')
    concurrency=read(OUT/'DDRAW-concurrency386-r1-analysis.json')
    audit=read(OUT/'DDRAW-local-expansion-audit.json')
    assert precision['complete'] and concurrency['passed']
    assert read(OUT/'preservation-after.json')==read(OUT/'preservation-before.json')
    # Independently verify instruction encodings and full relocation intervals.
    image=pe((REF/'consumer-images/ddraw.dll').read_bytes())
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;validated=[]
    for row in audit['rows']:
        if row['status']!='LOCAL_ARITHMETIC_PROVED':continue
        rva=row['RVA'];new=bytes.fromhex(row['new']);op=list(md.disasm(new[:3],rva))
        assert len(op)==1 and op[0].mnemonic=='lea' and op[0].size==3
        a,b=op[0].operands
        assert a.type==X86_OP_REG and b.type==X86_OP_MEM
        assert op[0].reg_name(a.reg)==op[0].reg_name(b.mem.base)==op[0].reg_name(b.mem.index)==row['register']
        assert b.mem.scale==2 and b.mem.disp==0
        for block in image.DIRECTORY_ENTRY_BASERELOC:
            for e in block.entries:
                if not e.type:continue
                assert e.type==3,'A non-HIGHLOW relocation requires its own width model'
                assert not (e.rva<rva+3 and e.rva+4>rva)
        validated.append(rva)
    assert len(validated)==audit['local_windows_proved']
    emit('DDRAW-local-expansion-encoding-validation.json',dict(passed=True,sites=validated,
        exact_three_byte_self_scaled_LEA=True,complete_HIGHLOW_overlap_intervals_checked=True,
        no_new_candidate_installed=True,source_sha256=sha(REF/'consumer-images/ddraw.dll')))
    iso=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'
    iso_hash=sha(iso);assert iso_hash=='09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606'
    budget=preflight(20_000_000)
    confirmed=precision['saving_confirmed_for_predeclared_component_domain']
    verdict='El ahorro quedó confirmado para el dominio de componente predeclarado.' if confirmed else 'El ahorro no quedó confirmado bajo todos los criterios predeclarados.'
    table='\n'.join('| '+b['name']+' | '+f"{b['primary']['median_saving_cycles']:.4f}"+' | '+f"{b['primary']['AA_absolute_p95']:.4f}"+' | '+('Sí' if b['precision_gate_passed'] else 'No')+' |' for b in precision['boots'])
    report=f'''# NT4 / 386 — continuación de DirectDraw, 2026-12-08

Se añadió el candidato local 0x1B14A al ya investigado 0x1B17C. Ambos sustituyen
`IMUL EAX,EAX,3` por `LEA EAX,[EAX+EAX*2]`, conservando tres bytes y las fronteras.
El candidato sigue sin admisión para sustituir la DLL del sistema o generar una ISO nueva.

## Corrección y recuperación

La prueba nueva de 0x1B14A conserva los ocho registros y seis flags finales en
una ventana sin accesos a datos/pila. Los estados intermedios de flags se tratan
como estados reales de cada versión; no se presupone igualdad de flags indefinidas.
Pasaron nueve llamadas de función, nueve breakpoints, 27 pasos y cuatro fallos
reales de memoria propia, con permisos restaurados y reintento de la misma
instrucción. Coincidieron registros, EFLAGS, metadatos de los fallos, píxeles,
padding y el resto de la asignación. La ruta anterior conserva además los 18
pasos del sitio 0x1B17C. No se certifican RF ni ediciones arbitrarias de contexto.

Se conserva el intento negativo con superficies del proveedor: la protección
falló con error 87. El ensayo de DDSD_LPSURFACE devolvió S_OK pero entregó otro
buffer al bloquearlo; se detuvo antes de proteger memoria ajena. La recuperación
sobre memoria propia no certifica esa ruta nativa de asignación de superficies.

La API pública pasó {concurrency['calls']} Blt en tres variantes y dos hilos por
variante: superficies independientes, referencias retenidas hasta el join,
{concurrency['checked_payload_and_padding_bytes']} bytes de píxeles/padding comprobados y cero errores.
Esto no prueba todos los interleavings ni dos propietarios simultáneos del mismo buffer.

## Rendimiento: campañas separadas

El piloto conservó sus 1152 muestras y falló su criterio. Una mediana favorable
no borró el grupo desfavorable ni los controles A/A ruidosos.

La campaña de precisión aumentó bloques y grupos, elevando únicamente la prioridad
del proceso/hilo NT4 invitado a HIGH/HIGHEST. Restauró esas prioridades al finalizar;
no cambió las del host. Reutilizó las pruebas funcionales/TF aprobadas. Sus cuatro
umbrales se fijaron antes de medir y permanecieron iguales. Se guardaron las 768
muestras de dos arranques y todos sus outliers.

| Arranque | Mediana de ahorro, ciclos/modelo/llamada | A/A absoluto p95 | Criterio principal |
|---|---:|---:|---|
{table}

{verdict}

El dominio es una copia superpuesta de un píxel en raster propio 4×4, función
interna nativa de DDRAW, bloques de 16384 llamadas, Am386-DX40 de 86Box con
intérprete y dynarec desactivado, bajo el controlador de depuración propio y las
prioridades indicadas. La métrica es tiempo inclusivo QPC/PIT escalado a ciclos
del modelo; no son ciclos físicos ni ahorro general de la API pública o de NT4.
El caso secundario de 4096 llamadas conserva su propia decisión, incluso si falla.
El resultado de prioridad alta no convierte el piloto anterior en un éxito.

## Ampliación estática y obligaciones

En la misma función se revisaron {audit['sites_reviewed']} multiplicaciones por tres:
{audit['local_windows_proved']} ventanas tienen prueba aritmética local y {audit['deferred']}
quedaron diferidas por memoria/pila o flags. Las pruebas idénticas se reutilizaron
por bytes y hash. Sólo dos sitios tienen la validación dinámica descrita; no se
instalaron los otros catorce ni se amplió una admisión de sistema por ese análisis.

Continúan abiertas las obligaciones globales de consumidores necesarios de código,
dominio de llamadores/superficies nativas y recuperación, y la admisión individual
antes de instalar. Una integración requerirá además su comparación A/B de API,
estabilidad, apagado/reinicio nativos, persistencia y selección de CPU correspondiente.
Strict, el contrato Performance anterior y los contraejemplos de GDI permanecen.

## Evidencia y reproducción

Los archivos `*-analysis.json`, las decisiones de ambas campañas, consultas SMT,
journals originales y deltas ZIP están en esta carpeta. Cada checkpoint de discos
se reconstruyó contra su base y se comprobó por SHA-256 completo y CRC, antes de
reutilizar el único conjunto de trabajo. No se duplicaron discos completos.
Para recalcular decisiones estadísticas desde los datos guardados se usan
`combine_DDRAW_timing_v53.py` y `combine_DDRAW_precision_v53.py`; no arrancan una VM.
La auditoría local se reproduce con `audit_DDRAW_local_windows_v53.py`.

La ISO v25 conserva SHA-256 `{iso_hash}`.
La cadena heredada pasó la comprobación de preservación antes/después. El recibo
de esta continuación enumera hashes de sus artefactos; es un recibo de evidencia,
no una admisión de parche. Crecimiento conservador conjunto observado antes del
cierre: {(budget['prior_v51_v52_conservative_bound_charged']+budget['v53_physical_bytes'])/1e9:.4f}
GB frente al límite autorizado de 15 GB. Se conservan las reservas de 25/35 GB.
'''
    report_path=OUT/'INFORME-CONTINUACION-DDRAW-20261208-ES.md';put(report_path,report.encode('utf-8'))
    closing=f'''\n## Cierre verificado de la continuación del 2026-12-08

Ambos arranques de precisión terminaron y se analizaron. {verdict}
La concurrencia de API pasó 432 Blt. Quedaron 16 ventanas con prueba aritmética
local (dos con validación dinámica) y 16 diferidas. El piloto fallido se conserva.
No hay nueva admisión o instalación de sistema, ni una ISO promovida.

Último checkpoint: `DDRAW-function-precision386-r2-compact-checkpoint.json`.
Estado de ejecución: no queda una VM propia activa; consultar siempre el lock y
su proceso antes de reanudar. Informe: `performance-v53/{report_path.name}`.
Recibo: `performance-v53/{receipt.name}`. Próximo trabajo: contratos de consumidores
y llamadores para los dos sitios; luego las catorce ventanas estáticas pendientes,
sin saltar sus obligaciones de datos, flags, depuración y recuperación.
'''
    state=ROOT/'CURRENT-STATE.md';body=state.read_text(encoding='utf-8')
    assert '## Cierre verificado de la continuación del 2026-12-08' not in body
    state.write_text(body+closing,encoding='utf-8')
    snapshot=OUT/'continuation-20261208';snapshot.mkdir(exist_ok=True)
    for name in ['CURRENT-STATE.md','INTERRUPTIONS.md']:put(snapshot/name,(ROOT/name).read_bytes())
    prefixes=['DDRAW-external-debug386-r1','DDRAW-owned-debug386-r1','DDRAW-owned-debug386-r2','DDRAW-function-debug386-r1',
        'DDRAW-function-timing386-r1','DDRAW-function-timing386-r2','DDRAW-concurrency386-r1',
        'DDRAW-function-precision386-r1','DDRAW-function-precision386-r2']
    selected=set()
    for prefix in prefixes:
        selected.update(p for p in (OUT/prefix).rglob('*') if p.is_file())
        selected.update(OUT.glob(prefix+'*.json'))
    for name in ['DDRAW-owned-debug-lab-r1','DDRAW-function-debug-lab-r1','DDRAW-function-timing-lab-r1',
        'DDRAW-concurrency-lab-r1','DDRAW-function-precision-lab-r1','SMT/DDRAW-extra-1B14A','SMT/DDRAW-local-expansion','continuation-20261208']:
        selected.update(p for p in (OUT/name).rglob('*') if p.is_file())
    selected.update(p for p in OUT.glob('DDRAW-*.json') if p.is_file())
    selected.update([report_path,OUT/'preservation-before.json',OUT/'preservation-after.json',
        OUT/'contract-adoption.json',OUT/'contract-decision.json',OUT/'PROPUESTA-CONTRATO-PERFORMANCE-ES.md'])
    sources=['prepare_DDRAW_owned_v53.py','DDRAW_owned_debug_v53.c','analyze_DDRAW_owned_v53.py',
        'prepare_DDRAW_function_v53.py','DDRAW_function_debug_v53.c','analyze_DDRAW_function_v53.py',
        'prove_DDRAW_extra_v53.py','prepare_DDRAW_timing_v53.py','DDRAW_function_timing_v53.c',
        'analyze_DDRAW_timing_v53.py','combine_DDRAW_timing_v53.py','DDRAW_concurrency_v53.c',
        'analyze_DDRAW_concurrency_v53.py','prepare_DDRAW_precision_v53.py','DDRAW_function_precision_v53.c',
        'analyze_DDRAW_precision_v53.py','combine_DDRAW_precision_v53.py','audit_DDRAW_local_windows_v53.py',
        'v53_common.py','build_guest_v53.py','run_guest_v53_r1.py','storage_v53.py',
        'checkpoint_private_v53.py','close_DDRAW_continuation_v53.py']
    source_snapshots=[]
    for name in sources:
        original=ROOT/name;frozen=snapshot/'sources'/name;put(frozen,original.read_bytes())
        selected.add(frozen)
        source_snapshots.append(dict(original_path=str(original.relative_to(ROOT)),
            frozen_path=str(frozen.relative_to(ROOT)),sha256=sha(frozen)))
    artifacts=[dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(selected)]
    emit(receipt.name,dict(UTC=datetime.now(timezone.utc).isoformat(),complete_continuation=True,
        system_admitted=False,system_integrated=False,ISO_promoted=False,
        precision_domain_saving_confirmed=confirmed,failed_pilot_preserved=True,
        artifacts=artifacts,source_snapshots=source_snapshots,iso=dict(path=str(iso),sha256=iso_hash),storage=budget,
        protected_chain_passed=True,one_owned_VM_at_a_time=True,
        no_VM_active_at_receipt=True,ended_processes=ended_processes,mutable_working_disks_excluded_from_seal=True,
        disk_states_preserved_by_verified_block_deltas=True))
    # Validate every published hash, including the resulting receipt's JSON shape.
    result=read(receipt)
    for row in result['artifacts']:assert sha(ROOT/row['path'])==row['sha256']
    emit('DDRAW-CONTINUATION-20261208-VERIFIED.json',dict(passed=True,
        receipt_sha256=sha(receipt),artifacts_verified=len(artifacts),report_sha256=sha(report_path),
        evidence_receipt_not_system_admission=True))
    print('Continuation receipt verified:',len(artifacts),'artifacts; system admission remains false',flush=True)

if __name__=='__main__':main()
