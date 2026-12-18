"""Archive evidence, verify the unchanged active VM and document this ISO."""
from pathlib import Path
import csv,hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from make_fast_cas_iso import WORK,FAST,PAYLOAD,digest,unlocked
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
SEARCH=ROOT/'reports/cas-expanded-v21'


def main():
    build=json.loads((WORK/'build.json').read_text());iso=Path(build['output'])
    assert digest(iso)==build['output_sha256']
    active=ROOT/'vm/original-386'
    preparation=json.loads((WORK/'cd-test-preparation.json').read_text())
    assert digest(active/'disk-386-v20.img')==preparation['active_disk_sha256']=='18c072b7ab60a82d475610c73b256f3246d9688f11509bc5803431fa2453653a'
    assert digest(active/'86box.cfg')==preparation['active_config_sha256']
    assert digest(active/'boot-cd-classic.img')==preparation['boot_source_sha256']
    p=pefile.PE(str(FAST/'ntoskrnl.exe'));c=Capture('iso-v21-installed386-run1',FAST)
    b=c.summary
    assert b['invisible'] and b['private_desktop_never_activated'] and b['bugcheck']==['0x0']*5
    assert b['logon_subsystem_observed_seconds']>=90 and b['fast_gate_exact'] and b['qsi_detour_exact']
    modules={x['name'].lower():x for x in c.modules()}
    wm=json.loads((WORK/'mp-modules/win32k.sys.static.json').read_text())
    graphics=unlocked((WORK/'mp-modules/win32k.sys').read_bytes())
    wp=pefile.PE(data=graphics);base=int(modules['win32k.sys']['base'],16);expected=rebased(wp,base)
    for op in wm['operations']:
        at=op['stub_rva'];size=op['stub_size']
        assert c.read(base+at,size)==expected[at:at+size],hex(at)
    assert all(c.val(base+rva)==c.ex[symbol] for symbol,rva in wm['helpers'].items())
    cm=json.loads((FAST/'cas.json').read_text())
    admission=c.read(c.base+cm['kernel']['stats_rva']+16,1)[0]
    installed=dict(passed=True,cpu_family=c.read(0xffdff138,1)[0],fast_gate_exact=True,qsi_detour_exact=True,
        win32k_root_then_smash_locks_exact_operations=len(wm['operations']),win32k_helpers_bound_correctly=True,
        cas_kernel_admission_cache=admission,original_winlogon=True,stable_seconds_after_logon=b['logon_subsystem_observed_seconds'],
        active_disk_config_and_boot_helper_unchanged=True)
    (WORK/'installed-runtime-verification.json').write_text(json.dumps(installed,indent=2)+'\n')
    boots=[]
    for label,family in [('iso-v21-cd386-run1',3),('iso-v21-cd486-run1',4)]:
        folder=ROOT/'reports'/label;record=json.loads((folder/'setup-kernel-verification.json').read_text())
        assert record['cpu_family']==family and record['bugcheck']==['0x0']*5
        assert record['exact_static_operations']==45 and not record['mismatched_operations']
        assert json.loads((folder/'result.json').read_text())['invisible']
        assert any(x['name'].lower()=='setupdd.sys' for x in json.loads((folder/'setup-modules.json').read_text()))
        record.update(passed=True,setupdd_loaded=True,smss_loaded=True)
        if family==4:
            assert 'Welcome to Setup' in json.loads((folder/'result.json').read_text())['guest_text_diagnostic']
            record['welcome_text_observed']=True
        else:
            record['welcome_text_observed']=False
            record['observation']='Guest RAM verifies running installer, MP kernel and SMSS; 86Box VGA text lives outside captured system RAM.'
        boots.append(record)
    search=json.loads((SEARCH/'review.json').read_text());assert search['complete'] and search['independent_import_rescan']
    review=json.loads((SEARCH/'new-candidates-reviewed.json').read_text())
    assert review['total']==7 and review['semantic_cases']==1344 and review['concurrency_cases']==896
    assert all(x['semantic_tests']['passed'] for x in review['candidates'])
    review['search_complete']=True
    review['new_kernel_import_calls']=14
    review['additional_call_review']=[]
    for call in search['calls']:
        if call['already_reviewed_name_and_rva']:continue
        at=int(call['rva'],16)
        if call['module']=='ws2ifsl.sys':
            status='Retain conditional CAS'
            reason='0x4d9 publishes only into a NULL slot; 0x521 clears only the expected entry. XCHG could overwrite a concurrent replacement.'
            replacement=None
        elif at==0x1b524:
            status='Retain conditional CAS'
            reason='Claims a NULL owner with the current thread pointer; no unconditional exchange or single-bit invariant.'
            replacement=None
        else:
            status='Protocol-dependent candidate; not approved'
            replacement='LOCK OR with a 16-bit mask' if at==0x5db5 else 'LOCK BTS bit 15'
            reason='Desired value sets bits, but guarded ownership, full-word comparisons, saved snapshots and all other writers need a complete lifetime/reuse proof. A bit-set instruction alone is not an approved replacement.'
        review['additional_call_review'].append(dict(module=call['module'],rva=call['rva'],status=status,
            possible_operation=replacement,reason=reason,integrated=False))
    assert len(review['additional_call_review'])==14
    (SEARCH/'new-candidates-reviewed.json').write_text(json.dumps(review,indent=2)+'\n')
    validation=dict(passed=True,iso=str(iso),sha256=build['output_sha256'],bytes=build['output_size'],
        file_updates=len(build['patches']),iso_joliet_verified=True,unchanged_file_aliases_verified=build['unchanged_file_aliases_verified'],
        boot_image_unchanged=True,variants=json.loads((WORK/'variant-tests.json').read_text()),
        cd_boots=boots,installed_386=installed,source_iso_retained=True,active_v20_unchanged=True,
        limitations=['No complete fresh installation repeated. CD boot and an existing installation with exact CD payloads were checked.',
        'Fast 386 CAS service is in the UP kernel; multiple 386 CPUs are unsupported. MP DLL variants preserve native >=486 instructions.',
        'New CAS candidates from the expanded search are not included in this ISO. No two-CPU guest boot is claimed.'])
    (WORK/'validation.json').write_text(json.dumps(validation,indent=2)+'\n')
    (iso.with_suffix('.iso.sha256')).write_text(build['output_sha256']+'  '+iso.name+'\n',encoding='ascii')
    with (WORK/'iso-file-map.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['path','expanded_sha256','expanded_size','stored_sha256','stored_size','new_extent'])
        writer.writeheader();writer.writerows({k:row[k] for k in writer.fieldnames} for row in build['patches'])
    es=f'''ISO NT4-386 v21: integración del prototipo CAS rápido
Fecha: 2026-12-02

Archivo: {iso}
Tamaño: {build['output_size']} bytes
SHA-256: {build['output_sha256']}
Fuente recuperada de G:\\Mi unidad: Windows NT 4.0 - 386 kernel v12 experimental.iso
SHA-256 de la fuente: {build['source_sha256']}
La fuente, el disco definitivo v20 y su configuración se conservan intactos.

CONTENIDO
Se actualizaron 68 rutas de binarios y LAYOUT.INF (69 entradas de archivo).
Se incluyen los parches acumulados v20, el kernel UP del prototipo y las
variantes UP/MP correspondientes de KERNEL32, WIN32K y WINSRV. Los controladores
opcionales que no formaban parte del parche anterior no se dan por compatibles
con el 386 por el hecho de estar presentes en el CD.

NTOSKRNL UP: {cm['output_kernel_sha256']}
Ruta rápida RVA 0x{cm['fast_rva']:X}, {cm['fast_size']} bytes; entrada NtQuerySystemInformation
RVA 0x{cm['kernel']['qsi_entry_rva']:X}. Páginas residentes de usuario RW, un 386,
PASSIVE_LEVEL, memoria ordinaria inferior a 32 MiB y operando dentro de una página.
El rechazo restaura el estado y deriva al auxiliar completo v20, conservando
errores de acceso, copy-on-write y el tratamiento de excepciones. En >=486 la
ruta de usuario usa CMPXCHG nativo.

KERNEL32 UP: {cm['kernel32_sha256']}
KERNEL32 MP: {digest(WORK/'variants/kernel32-mp.dll')}
La variante MP restaura los cinco LOCK en sus ubicaciones nativas definitivas,
incluido el de InterlockedExchange trasladado a RVA 0x5C0D0. No se escribe un
prefijo delante de un salto de desvío. La tabla LockPrefixTable queda coherente;
convertir MP mediante las reglas «smash locks» produce exactamente KERNEL32 UP.

WIN32K MP: {wm['output_sha256']}
Sus 14 alternativas y el LOCK ADD directo se reconstruyeron desde los bytes MP.
Los seis prefijos LOCK de CMPXCHG se trasladaron a las instrucciones nativas
dentro de los trampolines. WIN32K UP conserva el binario v20; las direcciones
IAT de los auxiliares de WIN32K permanecen iguales para el puente de VGA.
WINSRV se actualizó tanto en I386 como en I386/UNIPROC con el mismo binario v20.
NTKRNLMP conserva los parches estáticos v15 acumulados en v20; no recibe el
servicio CAS privado del kernel UP. El ámbito 386 sigue siendo un procesador.
No se ha validado una máquina con varios 386 ni un arranque con dos CPU.

VERIFICACIÓN
Lectura y descompresión de todas las rutas modificadas por ISO9660 y Joliet.
20.278 alias de archivo ajenos al cambio se compararon con la fuente. El Torito
y sus bytes de arranque se preservan; LAYOUT.INF refleja los tamaños nuevos.
Los checksum PE, las importaciones/exportaciones y las tablas LOCK se verifican
durante la construcción y las pruebas de variantes. WINLOGON es el original,
sin instrumentación de pruebas ni del medidor de rendimiento.

Variantes MP: 1.560 casos WIN32K y 2.496 casos CPL3 KERNEL32, además de 20
contextos de error. La prueba CPL3 modela el contrato del servicio privado;
no constituye una ejecución del auxiliar en un kernel MP.
Prototipo original: 13.312 casos y las pruebas reales de errores/COW/hilos ya
archivadas en cas-fast-v20/safety.json; se usan los mismos bytes del prototipo.
CD: Am386DX40+387/32 MiB y 486, invisibles, kernel de instalación MP cargado,
45 rutinas estáticas exactas en cada captura y ningún bugcheck. El 486 mostró
«Welcome to Setup». No se capturó el texto VGA del 386, que está fuera de la RAM
del sistema leída por el banco de pruebas.
Instalación existente en un clon 386: archivos extraídos de esta ISO, WIN32K MP
convertido mediante smash locks, WINLOGON original, servicios de inicio activos
y 90 segundos adicionales sin bugcheck. Las 14 rutinas de WIN32K y sus enlaces
IAT coinciden; la ruta CAS rápida y el desvío NtQSI coinciden con el CD.
Esto no equivale a repetir una instalación limpia completa ni mide su arranque.

BUSQUEDA ADICIONAL, SEPARADA DE LA ISO
Se examinaron 1.874 rutas del CD, 1.476 PE x86 distintos, 236 CMPXCHG y 27
llamadas CAS importadas: 13 directas y 14 a través de trampolines de importación.
Hay siete candidatos principales nuevos: seis XCHG en NDISTAPI y un LOCK AND
en HALNCR; pasaron 1.344 casos, 896 con sustituciones concurrentes simuladas.
Las 14 llamadas adicionales incluyen 10 posibles BTS bit 15 y un OR de máscara
de 16 bits en WIN32K, que requieren demostrar su protocolo de propiedad y
vigencia de objetos; tres llamadas conservan una condición indispensable.
Ningún candidato nuevo de esta búsqueda se integró en esta ISO.

DETALLE REPRODUCIBLE
reports/iso-v21/build.json: rutas, tamaños, extensiones y SHA de cada payload.
reports/iso-v21/iso-file-map.csv: mapa compacto de las entradas modificadas.
reports/iso-v21/validation.json: resultados y límites de las pruebas.
reports/cas-expanded-v21/new-candidates-reviewed.json: candidatos y condiciones.
make_fast_cas_iso.py: reconstrucción sin sobrescribir una ISO existente.
'''
    en=f'''NT4-386 v21 ISO: fast-CAS prototype integration
Date: 2026-12-02

File: {iso}
Size: {build['output_size']} bytes
SHA-256: {build['output_sha256']}
Source v12 SHA-256: {build['source_sha256']}
The source recovered from G:\\Mi unidad and the active v20 disk/configuration
are preserved unchanged.

CONTENTS AND CPU ROUTES
68 binary paths plus LAYOUT.INF were updated. All accumulated v20 payloads and
the exact fast-CAS prototype UP kernel are included. Corresponding UP/MP copies
of KERNEL32, WIN32K and WINSRV are updated. This does not certify every optional
device driver on the CD for a 386.
UP NTOSKRNL SHA-256: {cm['output_kernel_sha256']}
Fast gate RVA 0x{cm['fast_rva']:X}, {cm['fast_size']} bytes; NtQSI hook RVA 0x{cm['kernel']['qsi_entry_rva']:X}.
Eligibility: one admitted 386, PASSIVE_LEVEL, resident ordinary user-RW memory
below 32 MiB, operand contained in one page. Rejection restores the original
state and enters the full unchanged v20 helper, including access errors, COW,
and exception handling. CPUs >=486 retain the native user CMPXCHG route.
UP KERNEL32 SHA-256: {cm['kernel32_sha256']}
MP KERNEL32 SHA-256: {digest(WORK/'variants/kernel32-mp.dll')}
The five native LOCK prefixes are restored using their final LockPrefixTable
addresses, including InterlockedExchange's prefix relocated to RVA 0x5C0D0.
No prefix is placed before a detour jump. Applying NT4 smash-locks conversion
to the MP DLL yields the exact UP DLL.
MP WIN32K SHA-256: {wm['output_sha256']}
Its 14 detours and one direct LOCK ADD were rebuilt from the original MP file.
Six native CMPXCHG prefixes and their table entries move to the native branch
instructions. UP WIN32K is unchanged v20; helper IAT bindings remain identical
for VGA's bridge. Both WINSRV copies use the same v20 payload.
NTKRNLMP retains the static v15 changes inherited by v20; it does not contain
the UP-only private CAS service. Multiple 386 CPUs are unsupported. No two-CPU
guest boot has been validated in this integration.

VALIDATION
All modified files were extracted through both ISO9660 and Joliet, and their
expanded bytes were compared to the staged payloads. 20,278 unrelated file
aliases were checked against v12; El Torito boot bytes and parameters remain
unchanged. LAYOUT.INF size entries are updated. Production WINLOGON remains
original; no diagnostic benchmark is shipped.
MP variant tests: 1,560 WIN32K cases, 2,496 CPL3 KERNEL32 cases, plus 20 error
contexts. The CPL3 test models the existing private-service contract; it is not
a test of that service running inside an MP kernel.
The exact original prototype also has its archived 13,312 cases and real guest
error/COW/thread checks in cas-fast-v20/safety.json.
Invisible CD boots: Am386DX40+387/32 MiB and 486 both loaded the setup MP kernel,
45 exact static operation stubs and SETUPDD/SMSS, with zero bugchecks. The 486
displayed Welcome to Setup. 86Box's VGA text was outside captured system RAM.
An existing installation cloned for testing booted with exact CD files and
the root MP WIN32K converted using smash-locks rules. Startup services remained
alive for 90 additional seconds, with zero bugchecks, original WINLOGON, 14 exact
WIN32K stubs, correct helper bindings and exact fast-CAS/NtQSI detour bytes.
This is not a repeated complete fresh installation or a boot-time benchmark.

SEPARATE EXPANDED CAS SEARCH
1,874 CD paths, 1,476 unique x86 PE images, 236 decoded CMPXCHG sites and 27
imported CAS calls were screened. Calls comprise 13 direct IAT calls and 14
import-thunk calls. Seven principal new candidates passed 1,344 semantic cases,
including 896 simulated concurrent replacements: six XCHG loops in NDISTAPI and
one LOCK AND loop in HALNCR. The extra calls also expose ten possible WIN32K
BTS-bit-15 sites and one 16-bit-mask OR site, all requiring a complete ownership
and object-lifetime proof. Three additional calls retain essential conditional
CAS semantics. None of these new search candidates is integrated in this ISO.

EVIDENCE
reports/iso-v21/build.json and iso-file-map.csv: exact payload hashes/locations.
reports/iso-v21/validation.json: validation and limitations.
reports/cas-expanded-v21/new-candidates-reviewed.json: candidate evidence.
make_fast_cas_iso.py rebuilds without overwriting an existing ISO.
'''
    (WORK/'README-ES.txt').write_text(es,encoding='utf-8')
    (WORK/'README-EN.txt').write_text(en,encoding='utf-8')
    listing='\n'.join(f"{x['module']} {x['rva']}: {x['replacement']}" for x in review['candidates'])
    (SEARCH/'README-ES.txt').write_text('Busqueda ampliada de CAS en NT4\n\n'+listing+
        '\n\n1.344 casos semánticos, 896 con escrituras concurrentes simuladas. Candidatos no integrados.\n'
        'HALNCR: EAX/ECX se sobrescriben antes de usarse; las banderas se redefinen antes de observarse.\n'
        'NDISTAPI: bucle de intercambio incondicional; se conserva EAX anterior y las banderas del CAS exitoso.\n'
        'Requieren selector de CPU, conservación nativa >=486, relocaciones, contrato de fallos y pruebas de controlador.\n'
        'Se encontraron además 14 llamadas de kernel: 10 posibles BTS bit 15, 1 posible OR de máscara de 16 bits;\n'
        'requieren demostrar propiedad y vigencia de los objetos. Tres CAS son condicionales y deben conservarse.\n'
        'No es una prueba exhaustiva de llamadas resueltas dinámicamente ni de todos los protocolos de escritura.\n',encoding='utf-8')
    (SEARCH/'README-EN.txt').write_text('Expanded NT4 CAS search\n\n'+listing+
        '\n\n1,344 semantic cases, including 896 simulated concurrent writes. Candidates are not integrated.\n'
        'HALNCR: EAX/ECX are overwritten before use; arithmetic flags are overwritten before observation.\n'
        'NDISTAPI: unconditional exchange retry loop; previous EAX and successful CAS flags are preserved.\n'
        'Integration still requires CPU selection, native >=486 paths, relocations, fault contracts and driver validation.\n'
        '14 extra kernel calls include ten possible BTS-bit-15 sites and one possible 16-bit-mask OR; ownership\n'
        'and lifetime protocols remain unproved. Three calls retain essential conditional CAS semantics.\n'
        'Dynamic resolution and every writer protocol have not been exhaustively proved.\n',encoding='utf-8')
    print(json.dumps(dict(iso=str(iso),sha256=build['output_sha256'],validation=True,installed=installed,
                         principal_new_candidates=7,extra_kernel_calls=14),indent=2),flush=True)


if __name__=='__main__':main()
