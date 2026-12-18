"""Verify guest evidence, exact ISO payloads and unchanged definitive VM."""
from make_atomic_v22_iso import *
from inspect_installed_boot import FAT16
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
from cas_folds_v22 import CALLS
import csv,pefile


def main():
    build=json.loads((WORK/'build.json').read_text());assert iso.digest(DEST)==build['output_sha256']
    assert json.loads((OUT/'tests.json').read_text())['passed']
    assert json.loads((OUT/'guest-lab/probe-tests.json').read_text())['passed']
    guests=[]
    for kind,label in [('normal386','v22-normal386-run1'),('normal486','v22-normal486-run1'),
                       ('diag386','v22-diag386-run1'),('diag486','v22-diag486-run1')]:
        folder=ROOT/'reports'/label;r=json.loads((folder/'result.json').read_text())
        assert r['invisible'] and r['bugcheck']==['0x0']*5 and r['fast_gate_exact'] and r['qsi_detour_exact']
        assert {'winlogon.exe','services.exe','lsass.exe','csrss.exe'}<={p['name'].lower() for p in r['processes']}
        row=dict(kind=kind,label=label,passed=True,invisible=True,no_bugcheck=True)
        if kind.startswith('diag'):
            assert all(w['marker']==0x22cdd00d and w['cycles']==64 and w['error_return']==0 for w in r['gdi_workers'])
            assert len(r['win32k_call_counts'])==11 and all(x>0 for x in r['win32k_call_counts'])
            bts=r['win32k_bts_executions'];assert bts>0 if kind.endswith('386') else bts==0
            row.update(gdi_worker_threads=2,gdi_cycles=128,all_11_sites_executed=True,
                call_counts=r['win32k_call_counts'],bts_executions=bts,native_route_confirmed=kind.endswith('486'))
        else:
            assert r['win32k_new_stub_exact'] and r['win32k_11_calls_exact']
            prep=json.loads((WORK/(kind+'-prepared.json')).read_text())
            assert prep['winlogon_sha256']=='e959e38eb3e359b9ae6991873a056053728390ba4f8d1ab4214bd2c4dd2761a7'
            row.update(production_winlogon=True,exact_production_code=True)
        c=Capture(label,ROOT/'cas-fast-v20');modules={x['name'].lower():x for x in c.modules()}
        row['cpu_family']=c.read(0xffdff138,1)[0];assert row['cpu_family']==(3 if kind.endswith('386') else 4)
        guests.append(row)
    cd=iso.pycdlib.PyCdlib();cd.open(str(DEST));iso.WORK=WORK
    payloads=[]
    for row in build['patches']:
        for view,alias in [('iso_path',row['path']),('joliet_path',next(x['path'] for x in row['aliases'] if x['view']=='joliet_path'))]:
            data=iso.extract(cd,alias,view)
            raw=data if row.get('kind')=='text' else iso.unpack(data,'/final/'+view+alias)
            assert iso.sha(raw)==row['expanded_sha256']
        if row.get('kind')!='text':
            p=pefile.PE(data=raw);assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
            payloads.append(dict(path=row['path'],sha256=iso.sha(raw),bytes=len(raw)))
    logon=iso.unpack(iso.extract(cd,'/I386/WINLOGON.EX_'),'/final/WINLOGON.EX_')
    assert iso.sha(logon)=='e959e38eb3e359b9ae6991873a056053728390ba4f8d1ab4214bd2c4dd2761a7'
    cd.close()
    active=ROOT/'vm/original-386'
    hashes={name:iso.digest(active/name) for name in ['disk-386-v20.img','86box.cfg','boot-cd-classic.img']}
    old=json.loads((ROOT/'reports/iso-v21/cd-test-preparation.json').read_text())
    assert hashes['disk-386-v20.img']==old['active_disk_sha256']=='18c072b7ab60a82d475610c73b256f3246d9688f11509bc5803431fa2453653a'
    assert hashes['86box.cfg']==old['active_config_sha256'] and hashes['boot-cd-classic.img']==old['boot_source_sha256']
    report=dict(passed=True,iso=str(DEST),sha256=build['output_sha256'],bytes=build['output_size'],
        payloads=payloads,guests=guests,units=build['unit_tests'],boot_image_unchanged=True,
        all_payloads_iso_joliet_and_checksum_verified=True,production_winlogon_original=True,
        active_v20_unchanged=True,active_hashes=hashes,metadata_finalization=build.get('metadata_finalization'),
        limits=['No complete fresh installation repeated; final-code installed clones and real guest GDI workloads were tested.',
                'Optional NDISTAPI and NCR HAL paths have machine-code, paging and concurrency tests; no NCR hardware or live TAPI device workload is claimed.',
                'The separate simplified VGA prototype is not included. No elapsed-time performance improvement is claimed.',
                '386 compatibility remains one CPU and ordinary RAM below 32 MiB; NMI/DMA writers are outside the helper contract.'])
    (WORK/'validation.json').write_text(json.dumps(report,indent=2)+'\n')
    bm=json.loads((OUT/'build.json').read_text());bm.update(integrated_in_iso=True,iso=str(DEST),iso_sha256=report['sha256'],validation_report=str(WORK/'validation.json'),active_vm_installed=False)
    (OUT/'build.json').write_text(json.dumps(bm,indent=2)+'\n')
    with (WORK/'sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f);writer.writerow(['module','variant','original_rva','operation','replacement_rva'])
        for name in ['ndistapi.sys','halncr.dll']:
            m=json.loads((OUT/(name+'.static.json')).read_text())
            for op in m['operations']:writer.writerow([name,'CPU-selected',hex(op.get('original_cas_rva',op['rva'])),op.get('optimization','generic_direct_fallback'),hex(op['stub_rva'])])
        for variant in ['up','mp']:
            m=json.loads((OUT/('win32k-'+variant+'.json')).read_text())
            for at in CALLS:writer.writerow(['win32k.sys',variant,hex(at),'full-word guarded LOCK BTS bit 15',hex(m['stub_rva'])])
    d386=next(x for x in guests if x['kind']=='diag386');d486=next(x for x in guests if x['kind']=='diag486')
    es=f'''NT4-386 v22: integración de XCHG, LOCK AND y BTS protegido en WIN32K
Fecha: 2026-12-02

ISO: {DEST}
Tamaño: {report['bytes']} bytes
SHA-256: {report['sha256']}
La ISO v21 y la VM definitiva v20 se conservan intactas.

CAMBIOS INTEGRADOS
NDISTAPI.SYS: seis bucles completos de intercambio mediante CMPXCHG/JNE se
sustituyen en el 386 por XCHG, conservando el valor anterior en EAX y las banderas
del CAS exitoso. RVA: 0x3A8, 0x43A, 0x854, 0x96C, 0xB2C, 0xD29.
HALNCR.DLL: bucle 0x360E..0x361B (CMPXCHG en 0x3612) usa LOCK AND en el 386.
Se devuelve el valor anterior y el resultado calculado para conservar también
EAX/ECX, aunque el flujo original los sobrescribe. Se añaden alternativas directas
para las otras tres instrucciones XADD/CMPXCHG del módulo; no se dejan dependiendo
del manejador #UD del kernel. La rama nativa conserva el bucle original completo,
incluidas sus relocaciones y su prefijo LOCK.

WIN32K UP Y MP
Se integran once llamadas, no doce: se conserva la adquisición condicional del
propietario de hilo en 0x1B524. Las dos llamadas WS2IFSL también permanecen iguales.
Los once RVA integrados son: {', '.join(hex(x) for x in CALLS)}.
El sitio 0x5DB5 parecía un OR variable; el análisis de su función completa muestra
MOV ESI,0x8000 en 0x5D7A, por lo que también activa el bit 15.

No se elimina la condición de la palabra completa. El auxiliar compartido admite
únicamente el 386 real con la política UP existente. Comprueba que el nuevo valor
es esperado OR 0x8000 y que el DWORD está alineado, prepara memoria mediante el
auxiliar normal y, con interrupciones desactivadas, compara otra vez el DWORD
completo. Solo al coincidir ejecuta LOCK BTS. Si difiere, devuelve el valor actual
y conserva íntegramente el valor del otro hilo; la escritura del mismo valor
reproduce el intento de escritura del CMPXCHG fallido. Conserva registros,
EFLAGS aritméticas, IF y RET 4 de la llamada fastcall original. La información de
fallo identifica InterlockedCompareExchange del kernel vinculado, entrada +4.
Si el operando no cumple la forma/alineación, deriva al auxiliar original, que ya
tiene su alternativa directa del 386. El 486 y superiores derivan siempre a la
rutina nativa original. No se añaden importaciones ni se altera el enlace de VGA.

Por qué no basta un BTS incondicional: esperado=0x00000007, actual=0x00010007.
El CAS debe fallar y conservar 0x00010007; BTS a ciegas produciría 0x00018007.
La comprobación protegida conserva el cambio de otro hilo y evita ese error.

PRUEBAS
2.714 casos de código final: 1.224 de controladores, 96 del bucle AND, 86 de
paginación de controladores, 1.280 de llamadas WIN32K y 28 de errores/COW/cambios
concurrentes. WIN32K se probó con los auxiliares reales de los kernels UP y MP,
13 perfiles de CPU, dos bases de carga, IF=0/1 y conservación de registros/banderas.
Además, 88 casos verifican la instrumentación de diagnóstico, que no se distribuye.
Los clones normales 386/486 arrancaron con WINLOGON original, sin bugcheck y con
los once desvíos y el auxiliar exactos. En clones diagnósticos, dos hilos hicieron
64 rondas cada uno de crear DC/bitmap/pincel/pluma, seleccionar objetos y fuente,
dibujar blanco/negro, comprobar píxeles/tipos, restaurar y borrar objetos.
Los once sitios se ejecutaron en ambas CPU: {sum(d386['call_counts'])} llamadas y
{d386['bts_executions']} BTS en el 386; {sum(d486['call_counts'])} llamadas y cero
BTS en el 486. Sin errores de los trabajadores ni BSOD. Todas las pruebas fueron
invisibles. Los contadores no sirven como medición de velocidad ni de arranque.

ISO Y LIMITES
Cambian cuatro rutas PE y LAYOUT.INF. Se verificaron ambas vistas ISO/Joliet,
checksum PE, boot El Torito y 20.406 alias de archivo ajenos al cambio. Se corrigió
también el tamaño HALNCR de la sección SourceDisksFiles.x86. Los archivos PE finales
son idénticos a los probados; esa finalización cambió solo cinco bytes de tamaños
en LAYOUT.INF. El SHA anterior de las preparaciones se conserva en build.json.
No se repitió una instalación limpia completa. Los caminos del HAL NCR y del
dispositivo TAPI tienen pruebas de instrucciones/paginación/concurrencia; no se
afirma validación de hardware NCR ni de tráfico TAPI real. El ámbito 386 sigue
siendo un procesador, RAM ordinaria inferior a 32 MiB y sin escritores NMI/DMA.
No se ha medido si el BTS protegido acelera estas llamadas. La corrección de la
comparación completa se conserva incluso cuando limita la simplificación.

VIDEO, REVISIÓN SEPARADA
VGA.SYS y VIDEOPRT.SYS: cero opcodes BSWAP/XADD/CMPXCHG en sus secciones ejecutables.
MoveMemory, CompareMemory y ZeroMemory de VIDEOPRT reenvían al kernel. Se conservan
las anchuras y el orden de accesos a puertos y memoria del dispositivo.
VGA.DLL: prototipo separado, NO incluido en esta ISO, que simplifica los 13 cuerpos
BSWAP del 386 de 15 a 6 instrucciones ejecutadas, sin el segundo PUSHAD/POPAD ni
CLI; mantiene selector y bytes nativos del 486. Pasó 2.704 casos, 13 perfiles y
dos bases. Aún no tiene prueba de arranque/carga gráfica real ni mejora temporal
medida. Detalle: reports/video-study-v22/README-ES.txt.

MAPAS Y FUENTES
sites.csv: todos los lugares nuevos y sus auxiliares.
validation.json: evidencia de invitados, SHA y límites.
cas-folds-v22/*.json: asm, RVA, hashes y metadatos por binario.
cas_folds_v22.py y make_atomic_v22_iso.py: construcción y empaquetado.
guest_gdi_v22.py: instrumentación y carga de prueba, solo para clones.
'''
    en=f'''NT4-386 v22: XCHG, LOCK AND and guarded WIN32K BTS integration
Date: 2026-12-02

ISO: {DEST}
Size: {report['bytes']} bytes
SHA-256: {report['sha256']}
The v21 ISO and definitive v20 VM remain unchanged.

INTEGRATED CHANGES
NDISTAPI: six full CMPXCHG/JNE exchange loops use XCHG on the 386, preserving old
EAX and successful-CAS flags. RVAs: 0x3A8, 0x43A, 0x854, 0x96C, 0xB2C, 0xD29.
HALNCR: loop 0x360E..0x361B (CAS at 0x3612) uses LOCK AND. Old EAX and computed
ECX are reconstructed. Three other XADD/CMPXCHG sites receive generic direct
fallbacks. Native >=486 loops, LOCK prefixes and relocations are preserved.
WIN32K UP/MP: eleven call sites use a shared guarded bit-15 helper. The 0x1B524
conditional thread-owner acquisition and both WS2IFSL conditional calls remain
unchanged. The eleven RVAs are {', '.join(hex(x) for x in CALLS)}.
The apparent variable OR at 0x5DB5 is also bit 15: ESI is set to 0x8000 at 0x5D7A.

FULL-WORD CONDITION RETAINED
The existing CPU policy admits one real 386. Desired must equal expected OR
0x8000, and the DWORD must be aligned. After normal memory preparation, the
helper compares the complete DWORD again under CLI and executes LOCK BTS only
on a match. A mismatch returns the current value and writes that same value
back, preserving a concurrent replacement and the failed-CAS write attempt.
GPRs, arithmetic EFLAGS, IF, fastcall stack cleanup and the original kernel CAS
fault PC (bound export +4) are preserved. Unexpected operand shapes/alignment
tail-call the existing direct 386-compatible callee. CPUs >=486 always use the
original native callee. Imports and VGA helper bindings remain unchanged.
An unconditional BTS is unsafe: expected 7/current 0x10007 must fail without
changing memory, whereas blind BTS would produce 0x18007.

VALIDATION
2,714 final-code cases: 1,224 driver cases, 96 full AND-loop cases, 86 driver
paging cases, 1,280 WIN32K call cases and 28 paging/error/concurrency cases.
WIN32K uses actual UP and MP kernel helper code across 13 CPU profiles and two
load bases, including IF=0/1 and register/flag checks. Another 88 cases verify
the diagnostic probes, which are never included in the ISO.
Normal 386/486 clones booted with original WINLOGON and exact production calls
and helper bytes, with no bugcheck. Diagnostic clones ran two real GDI threads,
64 rounds each: create/select/draw/check/restore/delete DCs, bitmaps, brushes,
pens and fonts. All eleven sites executed on both CPUs: {sum(d386['call_counts'])}
calls/{d386['bts_executions']} BTS executions on the 386, and {sum(d486['call_counts'])}
calls/zero BTS executions on the 486. Worker pixel/type checks passed; no BSOD.
Every guest test was invisible. These counts are not performance measurements.

ISO AND LIMITS
Four PE paths and LAYOUT.INF change. ISO9660/Joliet, PE checksums, El Torito and
20,406 unrelated file aliases were verified. HALNCR's x86-only size entry was
also corrected. Final PE files are byte-identical to the tested files; the
metadata finalization changes only five size characters in LAYOUT.INF, with
the prior preparation SHA recorded in build.json.
No complete fresh installation was repeated. Optional NCR/TAPI paths have
machine-code, paging and concurrency tests, not real NCR hardware or live TAPI
traffic validation. 386 support remains one CPU and ordinary RAM below 32 MiB,
excluding NMI/DMA writers. No speedup is claimed for the guarded BTS helper.

SEPARATE VIDEO REVIEW
VGA.SYS/VIDEOPRT.SYS have no BSWAP/XADD/CMPXCHG opcode bytes in executable
sections. VIDEOPRT memory helpers forward to NTOSKRNL. Device access widths and
ordering are unchanged. A separate VGA.DLL prototype simplifies thirteen 386
BSWAP bodies from fifteen to six instructions while retaining the CPU selector,
all other registers/EFLAGS and native >=486 bytes. It passed 2,704 cases, thirteen
CPU profiles and two load bases. It is NOT in this ISO and still lacks a real
graphics-workload boot and elapsed-time measurement.

EVIDENCE
sites.csv; validation.json; cas-folds-v22/*.json; cas_folds_v22.py;
make_atomic_v22_iso.py; guest_gdi_v22.py (diagnostic-only).
'''
    (WORK/'README-ES.txt').write_text(es,encoding='utf-8');(WORK/'README-EN.txt').write_text(en,encoding='utf-8')
    print(json.dumps(dict(iso=str(DEST),sha256=report['sha256'],validated=True,
        guest_tests=[{k:v for k,v in r.items() if k in ['kind','gdi_cycles','bts_executions','all_11_sites_executed','cpu_family']} for r in guests],
        active_v20_unchanged=True),indent=2),flush=True)


if __name__=='__main__':main()
