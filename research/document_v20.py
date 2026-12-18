"""Bilingual v20 release, precise sites, evidence and independently verified ZIP."""
from kernel_cas_v20 import *
import csv,zipfile
DOC=ROOT/'documentation/v20'
def main():
    DOC.mkdir(exist_ok=True);m=json.loads((OUT/'cas.json').read_text());k=m['kernel'];u=m['user']
    installed=json.loads((ROOT/'reports/kernel-386-v20-installed.json').read_text());tests=json.loads((OUT/'cas-tests.json').read_text())
    fixed=json.loads((ROOT/'reports/cas-zero-v20/fixed-constant-review.json').read_text());bits=json.loads((ROOT/'reports/cas-bit-v20/review.json').read_text())
    rows=json.loads((ROOT/'documentation/v19/instruction-sites.json').read_text())
    new=[dict(version='v20',module='ntoskrnl.exe',rva=hex(0x588bc),patch='E9 rel32 + NOP (6 bytes)',role='Private conditional CAS service; ordinary QSI replays MOV EAX,FS:[0]',helper_rva=hex(k['gate_rva'])),
         dict(version='v20',module='ntoskrnl.exe',rva=hex(0x1c680),patch='E9 rel32 + NOP (6 bytes)',role='Private tagged exception context RF repair; original PUSH/PUSH replay',helper_rva=hex(k['rf_fix_rva'])),
         dict(version='v20',module='kernel32.dll',rva=hex(0x514c),patch='E9 rel32 + 3 NOP (8 bytes)',role='InterlockedCompareExchange CPU selector, 386 syscall / 486 original CMPXCHG',helper_rva=hex(u['entry_rva']))]
    (DOC/'instruction-sites.json').write_text(json.dumps(rows+new,indent=2)+'\n')
    with (DOC/'new-sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,list(new[0]));w.writeheader();w.writerows(new)
    for src in [OUT/'cas.json',OUT/'cas-tests.json',OUT/'pe-audit.json',OUT/'guest-validation.json',ROOT/'reports/cas-zero-v20/fixed-constant-review.json',ROOT/'reports/cas-bit-v20/review.json']:
        shutil.copyfile(src,DOC/src.name)
    detail=f'''
EXACT BUILD / SITIOS EXACTOS
Private class: 0x386ca500, NtQuerySystemInformation / INT 2E, existing service 0x7c.
Kernel QSI detour: RVA 0x588bc, native continuation 0x588c2.
Kernel helper: RVA {hex(k['handler_rva'])}, {k['handler_size']} bytes.
Kernel selector: RVA {hex(k['gate_rva'])}, {k['gate_size']} bytes.
Kernel exception hook: RVA 0x1c680, continuation 0x1c686.
RF helper: RVA {hex(k['rf_fix_rva'])}, {k['rf_fix_size']} bytes.
KERNEL32 export: RVA 0x514c. Original CMPXCHG remains RVA 0x5159.
KERNEL32 wrapper: RVA {hex(u['entry_rva'])}, {u['entry_size']} bytes.
Native gateway: RVA {hex(u['native_gateway_rva'])}.
CPU cache: RVA {hex(u['cache_rva'])}; 0=uninitialized, 1=386, 2=native.
NtRaiseException syscall ID 0x84; CONTEXT_FULL plus private marker 0x40000000.
Full emitted assembly, exact source/output hashes and relocation RVAs: cas.json.

VALIDATION COUNTS / CASOS
Helper: {tests['helper_cases']}; CPU gate: {tests['gate_cases']}; CPL3 wrapper:
{tests['cpl3_cases']}; error contexts: {tests['full_error_context_cases']}; scoped
RF fix: {tests['rf_context_fix_cases']}. CPU profiles: 13; kernel/user bases: two.
Fixed-constant loop equivalence prototypes: 245 CPL3 cases, constants 0,1,-1,
0x80000000,0x12345678. These are not additional installed call sites.
Original export context reference: v20-reference486-final-seh.
386/486 SEH+COW+thread workloads: v20-386-thread-final / v20-native486-seh-thread.
Final normal-WINLOGON boots: v20-private386-final (210s; 90s after logon),
v20-native486-final2 (150s), both invisible, no bugcheck.

ACTIVE / ACTIVA
vm/original-386/86box.cfg -> disk-386-v20.img
SHA256: {installed['active_disk_sha256']}
Rollback: 86box-v19.cfg -> disk-386-v19.img
SHA256: {installed['rollback_sha256']}
NTOSKRNL SHA256: {k['output_sha256']}
KERNEL32 SHA256: {u['output_sha256']}

PRIMARY GUIDANCE / REFERENCIAS
https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record
https://learn.microsoft.com/en-us/windows/win32/debug/exception-dispatching
NT4 binary layouts/IDs/offsets were verified locally, not inferred from current docs.
'''
    es='''WINDOWS NT4 PARA 386 - v20 - AUXILIAR CAS INTEGRADO - 2026-12-02

ESTADO
v20 esta instalada y seleccionada. v19 conserva su disco y configuracion
exactos para volver. Solo cambian NTOSKRNL.EXE y KERNEL32.DLL respecto a v19;
los otros 63 binarios de payload son identicos. Se verificaron 66 rutas de
payload en el disco final. WINLOGON vuelve a ser el original, sin pruebas.
No se genero una ISO ni se cambiaron los trece llamadores de CAS.

FUNCIONAMIENTO
InterlockedCompareExchange pasa por un selector ID/AC/CPUID en cache. El 486+
ejecuta el CMPXCHG original y no llama al auxiliar. En un solo 386 se usa
una llamada de sistema privada; el kernel conserva el valor esperado y solo
escribe si coincide. Devuelve el valor anterior completo. Se guardan IF,
registros no volatiles, pila y banderas; no hay CLI/STI en modo usuario.
La SSDT e IDT permanecen intactas y la clase publica QSI sigue su rutina original.

El auxiliar valida rango, desbordamiento, permisos PDE/PTE y RAM ordinaria
inferior a 32 MiB. Comprueba primero la lectura de TODAS las paginas y despues
los permisos de escritura si hace falta. Una pagina ya RW tiene camino rapido.
Las paginas ausentes/COW se resuelven con el MmAccessFault nativo, IF habilitado;
despues vuelve a CLI y revalida todas las paginas antes del CAS. No modifica
PTE a mano. El commit es condicional y atomico frente a hilos/interrupciones
en el dominio uniprocesador. Incluso un CAS fallido prepara/escribe el valor
anterior, respetando escritura y copy-on-write. Hay seis reintentos acotados.

ERRORES DE ACCESO
El protocolo distingue dato valido y error por CF; el valor anterior puede
tener cualquier patron, incluso 0xc0000005. En error devuelve direccion por
EDI privado y lectura/escritura por ZF privado. El envoltorio conserva EDI
publico, reconstruye EXCEPTION_RECORD y CONTEXT y llama al NtRaiseException
nativo en primera oportunidad. PC/EIP son el CMPXCHG original, ESP incluye
su retorno/argumentos originales, EAX contiene el comparando y ECX/EDX los
operandos originales. Los otros registros y selectores tambien se conservan.
AV, guard y stack overflow mantienen su estado; otros errores del gestor
se convierten en STATUS_IN_PAGE_ERROR con el estado subyacente como tercer
parametro, igual al camino de page fault de esta build.

NT4 limpia RF al convertir un contexto de software. Un hook acotado, despues
del sondeo/copia/conversion nativos de NtRaiseException, repone RF solo para
el paquete privado marcado del CAS en un 386 admitido y PC/CS exactos.
Las excepciones ordinarias y el 486 reproducen las instrucciones desplazadas.
Los diez casos reales coinciden con el 486 en codigo, parametros, PC y todos
los registros/segmentos/banderas capturados: NULL, direccion baja, limite
de usuario, direccion de kernel, desbordamiento, RO con coincidencia y sin
ella, cruce a NOACCESS, PAGE_GUARD y reparacion de permisos con continuacion.
Si un handler reanuda en el PC original del CMPXCHG en el 386, el #UD de usuario
anterior sigue disponible para ese caso excepcional. El camino normal del
auxiliar no genera #UD. El hook de #UD de v19 permanece byte a byte intacto.

COPY-ON-WRITE REAL Y OTRO HILO
Se creo una seccion pagefile-backed de dos paginas, una vista RW y tres
alias PAGE_WRITECOPY no leidos antes de cada CAS. Exito: 7->9 solo en el
alias; la fuente sigue 7. Fallo: comparando 6 frente a 7 devuelve 7; despues
otro cambio de la fuente a 13 deja el alias en 7, demostrando su privatizacion
incluso sin coincidencia. Cruce de paginas: el alias cambia 12345678 a
89ABCDEF y la fuente conserva 12345678. Tambien pasa el DWORD sobre dos
paginas demand-zero nuevas. Las vistas/handle de seccion de prueba se cierran.

RtlCreateUserThread crea un segundo hilo real que publica 22222222 despues
de que el llamador observa 11111111. Tras esperar su fin, CAS intenta poner
cero con el valor antiguo: devuelve 22222222 y lo conserva en memoria, tanto
en 386 como en 486. WS2HELP RVA 2280 mantiene exactamente este contrato
condicional: su CALL original ahora utiliza el auxiliar central en el 386.

BUSQUEDAS SOLICITADAS POR SEPARADO
Constantes: 638 PEs de usuario, 13 imports CAS y tres posibles bucles por API.
El unico Exchange conocido cero es WS2HELP 2280; al fallar salta a 22da,
no repite borrando cualquier valor. No se aprobo otro XCHG. Los 99 bucles
XCHG anteriores ya aceptan cualquier argumento, incluido cero o una constante.
Bits/NOT: 658 PEs inspeccionados, 23 con prefijo de opcode y 209 CMPXCHG
decodificados. No se aprobo una sustitucion nueva BTS/BTR/BTC/NOT. Hay bytes
de tablas de generacion de codigo (por ejemplo MSVBVM50) que no son flujo
ejecutado demostrado. WIN32K conserva comparaciones del DWORD completo y
valores anteriores vivos. No basta encontrar AND/OR de un bit. No hay
FLTMGR.SYS en el disco; los RVA de Server 2003 no identifican sitios NT4.
Los informes conservan candidatos/contextos y limites del analisis estatico.

LIMITES Y REPRODUCCION
Kernel UP de esta build, un 386 y 32 MiB de RAM ordinaria; CLI no excluye
escritores NMI/DMA ni otros procesadores. No se midio hardware fisico, ni
se forzo un error de disco real: el mapeo de estados I/O se prueba en Unicorn.
No se vuelve a atribuir a v20 el 11% medido en el prototipo anterior; los
chequeos de error finales cambiaron y no se repitio un benchmark de ciclos.
Los arranques comprueban modulos residentes y caches, no ejecucion de cada
sitio historico. Drivers no cargados conservan las pruebas anteriores.
El catalogo combina los 830 sitios previos y tres nuevos detours, 833 filas.

kernel_cas_v20.py construye; test_cas_v20.py, audit_pe_v20.py y verify_v20.py
verifican. cas_guest_v20.py solo genera el WINLOGON de laboratorio;
prepare_cas_v20.py crea copias, boot_cas_v20.py las prueba invisiblemente y
promote_vm_v20.py exige los informes antes de activar. Los scripts requieren
el proyecto, la v19 exacta, bibliotecas y emuladores existentes. Para volver,
usar 86box-v19.cfg y su disco con el emulador detenido. El ZIP contiene
payloads, scripts, catalogo y evidencia; no discos de VM ni ISOs.
'''
    en='''WINDOWS NT4 FOR 386 - v20 - INTEGRATED CONDITIONAL CAS HELPER - 2026-12-02

v20 is active; the exact v19 disk/config are retained for rollback. Only
NTOSKRNL.EXE and KERNEL32.DLL change; 63 other payload binaries are identical.
All 66 payload paths were verified. Production WINLOGON is original; no ISO.

KERNEL32 InterlockedCompareExchange uses its cached ID/AC/CPUID selector.
486+ runs original CMPXCHG; the 386 calls a private kernel service. The full
expected-value condition, old-value return, nonvolatile registers, stack
and arithmetic flags are preserved. User mode never executes CLI/STI.
The helper checks all pages for read access before write preparation, uses
native MmAccessFault with IF enabled for paging/COW, then revalidates every
page under CLI before the conditional commit. Already-RW pages stay fast.
Failed comparisons still prepare/write the old word, including COW effects.
SSDT/IDT remain unchanged; ordinary QSI classes replay their original entry.

CF distinguishes an old word from an error; private EDI carries the fault
address and private ZF the access type. The wrapper builds native exception
and full general/segment context records, preserving original CMPXCHG PC,
argument/return stack, comparand, pointer, exchange value and nonvolatile
state. NtRaiseException performs native first-chance dispatch. AV, guard and
stack-overflow statuses are direct; other paging failures become IN_PAGE_ERROR
with the underlying status, matching this build's page-fault path.
A scoped post-validation/context-conversion hook restores hardware-fault RF
only for the marked private CAS context on an admitted 386 with exact PC/CS.
Ordinary exceptions and 486 follow the displaced original instructions.
Ten actual guest error cases match original 486 code, parameters and captured
GPRs/selectors/flags exactly: null/low/probe/kernel/overflow addresses,
readonly matching/nonmatching CAS, noaccess page crossing, guard notification
and user-handler protection repair followed by continuation. Resuming at the
original CMPXCHG PC on a 386 can use the retained user #UD fallback in that
exceptional case; normal helper calls do not generate #UD. The old #UD hook
is byte-identical to v19.

Actual pagefile sections and fresh untouched PAGE_WRITECOPY aliases verify:
successful CAS changes only the private view; failed CAS also privatizes
(later source write 7->13 leaves its alias at 7); cross-page CAS changes
12345678->89ABCDEF without changing the source. Fresh demand-zero page
crossing also passes. Test views and section handles are released.
A real second thread publishes 22222222 after the caller observed 11111111.
Conditional CAS-to-zero returns 22222222 and preserves it on both CPUs.
WS2HELP 2280 retains that condition and its unchanged CALL uses the new central
helper on 386. No unconditional XCHG replaces that conditional clear.

Separate searches: 638 user PEs / 13 CAS imports yield one known zero-write
site, WS2HELP 2280; mismatch exits to 22da rather than retrying arbitrary values.
No new fixed-constant XCHG site is approved. Earlier 99 XCHG loops accept any
exchange argument. A fresh bit/NOT scan checks 658 PEs, 23 opcode-prefiltered
modules and 209 decoded CMPXCHG sites; no new BTS/BTR/BTC/NOT site is approved.
Some decoded bytes are code-generator tables rather than proven executable
flow. WIN32K uses full-DWORD conditions/old values. FLTMGR.SYS is absent;
Server 2003 RVAs are not NT4 sites. Static review limitations remain explicit.

Scope: exact UP build, one 386, 32 MiB ordinary RAM, no NMI/DMA writers or SMP
atomicity claim. No physical-hardware timings or damaged-device I/O faults;
I/O status mapping is unit-tested. The previous prototype's 11% timing is not
reclaimed for the changed final error implementation. Idle boots verify
resident bytes/caches, not every historical call site. Historical payloads
retain prior evidence. Full catalog: 830 earlier rows plus three new detours.

Build/test/audit/guest/verify/promote scripts require the existing project,
exact v19 inputs, Python libraries and emulators. Test WINLOGON is laboratory
only. Production disk uses original WINLOGON. Roll back with saved
86box-v19.cfg and disk while the emulator is stopped. ZIP includes full
payloads, bilingual notes, catalog, scripts and evidence, without ISO/VM disks.
'''
    (DOC/'README-ES.txt').write_text(es+detail,encoding='utf-8');(DOC/'README-EN.txt').write_text(en+detail,encoding='utf-8')
    files=[]
    for p in OUT.rglob('*'):
        if p.is_file():files.append((p,'payload/'+p.relative_to(OUT).as_posix()))
    for folder in [DOC,ROOT/'documentation/v19']:
        for p in folder.iterdir():
            if p.is_file() and p.name!='SHA256SUMS.txt':files.append((p,'documentation/'+folder.name+'/'+p.name))
    scripts=['kernel_cas_v20.py','cas_guest_v20.py','prepare_cas_v20.py','boot_cas_v20.py','test_cas_v20.py','audit_pe_v20.py','audit_zero_cas_v20.py','audit_fixed_cas_v20.py','audit_bit_cas_v20.py','verify_v20.py','promote_vm_v20.py','document_v20.py',
        'cas_syscall_lab.py','test_cas_syscall_lab.py','prepare_cas_lab.py','static_386_pe.py','user_decrement_v18.py','kernel_386_v14.py','test_static_386_v14.py','test_cpu_family_v13.py','test_ring3_atomic_family.py','inspect_installed_boot.py','prepare_static_vm_v14.py','promote_static_v14.py','promote_vm_v19.py','promote_vm_v18.py','verify_runtime_v18.py','verify_runtime_v17.py','verify_runtime_v16.py','verify_static_runtime_v15.py','analyze_static_runtime_v14.py','headless_boot_v14.py','boot_86box_private_v14.py','probe_private_guest_v14.py','audit_atomic_folds.py','audit_atomic_import_calls.py']
    files += [(ROOT/name,'scripts/'+name) for name in scripts]
    files.append((ROOT/'reports/kernel-386-v20-installed.json','reports/kernel-386-v20-installed.json'))
    for label in ['v20-reference486-final-seh','v20-386-thread-final','v20-native486-seh-thread','v20-private386-final','v20-native486-final2']:
        for name in ['result.json','static-runtime-integrity.json','guest-ram.bin']:
            path=ROOT/'reports'/label/name
            if path.exists():files.append((path,'reports/'+label+'/'+name))
    (DOC/'SHA256SUMS.txt').write_text(''.join(sha(p.read_bytes())+'  '+name+'\n' for p,name in files));files.append((DOC/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-v20-patch-and-documentation.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for line in z.read('SHA256SUMS.txt').decode().splitlines():
            h,name=line.split('  ',1);assert sha(z.read(name))==h
    print('v20 package verified',target.stat().st_size,sha(target.read_bytes()),len(files),'files')
if __name__=='__main__':main()
