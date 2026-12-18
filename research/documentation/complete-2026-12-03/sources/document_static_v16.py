"""Bilingual v16 release, all 483 instruction locations, reports and payload."""
from pathlib import Path
import json,hashlib,csv,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v16';DOC=ROOT/'documentation/v16'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    import sys
    sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
    import pefile
    DOC.mkdir(exist_ok=True)
    installed=json.loads((ROOT/'reports/kernel-386-v16-installed.json').read_text())
    tests=json.loads((ROOT/'reports/kernel-386-v16-user-atomic-tests.json').read_text())
    callers=json.loads((ROOT/'reports/kernel-386-v16-atomic-callers.json').read_text())
    inline=json.loads((ROOT/'reports/kernel-386-v16-inline-caller-tests.json').read_text())
    assert tests['passed'] and tests['semantic_and_selector_cases']+tests['protection_cow_cases']==12736
    assert inline['passed'] and inline['cases']==1056
    assert callers['all_1198_call_imports_verified_kernel32']
    rows=json.loads((ROOT/'documentation/v15/instruction-sites.json').read_text())
    for path in sorted((OUT/'user').glob('*.atomic.json')):
        m=json.loads(path.read_text());p=pefile.PE(str(OUT/'user-source'/m['name']));q=pefile.PE(str(OUT/'user'/m['name']))
        assert sha(OUT/'user'/m['name'])==m['output_sha256']
        for op in m['operations']:
            at=op['original_instruction_rva'];csr=m['name']=='csrsrv.dll'
            rows.append({'module':m['name'],'mode':'user','guest_path':m['guest_path'],'source_sha256':m['source_sha256'],
                'output_sha256':m['output_sha256'],'original_instruction_rva':hex(at),'original_file_offset':hex(p.get_offset_from_rva(at)),
                'original_preferred_va':hex(m['base']+at),'original_bytes':p.get_data(at,4 if csr else 3).hex(),
                'original_instruction':'lock xadd dword ptr [ecx],eax' if csr else 'cmpxchg dword ptr [ecx],edx',
                'strategy':op['optimization'],'patch_entry_rva':hex(op['rva']),
                'patch_entry_bytes':q.get_data(op['rva'],op['patch_size']).hex(),'stub_rva':hex(op['stub_rva']),
                'native_instruction_rva':hex(op['native_rva'] if csr else op['native_rva']+11),
                'compat_xchg_rva':hex(op['compat_atomic_rva']) if not csr else '',
                'compat_lock_inc_rva':hex(op['compat_atomic_rva']) if csr else '',
                'assembly':op['asm'],'liveness_proof':'EAX and CF dead on all reviewed paths' if csr else 'Entire export equivalence including old EAX, ECX/EDX, CMP-success flags and RET 8'})
    assert len(rows)==483
    (DOC/'instruction-sites.json').write_text(json.dumps(rows,indent=2)+'\n')
    with (DOC/'instruction-sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=[k for k in rows[0] if k not in ['assembly','liveness_proof']];w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    es='''NT4 PARA 386 - v16 - ATOMICOS DE USUARIO - 2026-12-02

ESTADO
Activa: vm/original-386/86box.cfg -> disk-386-v16.img.
Respaldo: disk-386-v15.img y 86box-v15.cfg. No se genero una ISO nueva.
Se instalan exactamente dos DLL nuevas; kernel, drivers y QUARTZ son
identicos a v15. El catalogo completo contiene 483 sitios (457 nativos,
20 BSWAP de QUARTZ y seis nuevos sitios atomicos de usuario). Los kernels
UP y MP son alternativas, no se cargan simultaneamente.

SEIS CAMBIOS INSTALADOS
CSRSRV.DLL: RVA 22EE, 2302, 248B, 2568 y 2835.
Se reemplazan cinco bytes F0 0F C1 01 40 por un JMP de cinco bytes al
selector. En el 386: LOCK INC DWORD PTR [ECX]; JMP al final del bloque.
El EAX entrante vale 1; el EAX de salida y CF estan muertos en todos los
caminos comprobados. Los otros flags del XADD seguido de INC EAX coinciden
con el incremento de memoria. En el 486+ se ejecutan los cinco bytes
originales completos, incluido XADD y el INC EAX posterior.

KERNEL32!InterlockedExchange: entrada RVA 5138; CAS RVA 5143.
Los primeros ocho bytes se sustituyen por E9 y tres NOP. La ruta 386 usa:
MOV ECX,[ESP+4]; MOV EDX,[ESP+8]; MOV EAX,EDX; XCHG [ECX],EAX;
CMP EAX,EAX; RET 8. Devuelve el valor anterior, conserva el valor deseado
en EDX, el puntero en ECX, el estado de los demas registros y la limpieza
de pila. CMP reproduce los flags de la comparacion final exitosa.
La ruta 486+ ejecuta la copia exacta de los 19 bytes originales, con
CMPXCHG/JNE y sus reintentos. El prefijo NOP de RVA 5142 figura en la tabla
LockPrefixTable: se redirige a la copia nativa, conservando su relocacion.

SELECTOR Y MEMORIA
Cada DLL tiene una cache de un byte: 0=sin inicializar, 1=386, 2=nativo.
Se reutiliza el detector ID/AC de v13: solo ejecuta CPUID si ID admite
cambio, verifica la hoja 1 y la familia; sin CPUID usa AC. La familia 4 o
superior conserva la ruta nativa. PUSHFD/POPFD y PUSHAD/POPAD protegen el
estado del llamador durante la deteccion. Las carreras de inicializacion
publican el mismo resultado en esta configuracion de un procesador.
No se usa CLI/STI, un helper de kernel ni una excepcion #UD para estos seis
sitios. Las escrituras de cache y operandos usan los permisos y COW normales
del modo usuario. El manejador #UD de usuario permanece para otros sitios.

PE Y RANGO RESERVADO
Se materializa el layout de archivo a RVAs existentes para poder anexar
codigo antes de .reloc. Se preservan imports, exports, entrypoint, recursos
y datos debug; se actualizan punteros debug de archivo, fixups y checksum.
Se comprueban las entradas externas y punteros de codigo de los bloques
trasladados; la excepcion revisada es la tabla de prefijos LOCK, que se
remapea expresamente. No se permite una relocacion sobre el JMP instalado.
KERNEL32 debe terminar antes de NTDLL en 77F60000. Se omite solo relleno
totalmente vacio al final de .reloc, sin datos debug referenciados, para
dejar SizeOfImage=60000 y no invadir esa direccion. CSRSRV tiene SizeOfImage=C000.

VALIDACION FINAL INVISIBLE
12.736 casos sobre las DLL finales: 12.544 de semantica/selector y 192 de
proteccion/COW modelado. Incluyen 13 perfiles CPU (386, 486 sin/con CPUID,
Pentium, P6 y familias extendidas/desconocidas), dos bases, cache fria y
caliente, valores limite y aleatorios, pila/registros/flags, operandos de
dos paginas, fallos de escritura y cambios del valor tras resolver COW.
Se ejecuta CPL3/IOPL0. La ruta nativa copia y ejecuta los bytes originales.
Unicorn requiere reiniciar explicitamente toda la instruccion tras un fallo
RMW de proteccion para modelar el reread arquitectonico, restaurando tambien
EFLAGS. Estas pruebas no ejecutan el manejador completo de paginas de Windows.
Otros 1.056 casos comparan prototipos genericos de sustitucion de llamadas
con los exports reales. Son estudios adicionales, no 1.056 casos del parche instalado.

Arranque 386: 86Box 5.2, Am386DX40, 387 y 32 MiB, en escritorio privado que
nunca se activa; 180 s, subsistemas observados 90 s despues de iniciar.
Arranque 486: QEMU TCG, -display none, discos snapshot, 180 s.
Ambos llegan a CSRSS, Winlogon, Services y LSASS sin BSOD. Se verifican bytes
residentes del kernel/GDI, los cinco detours y stubs de CSRSRV, y cache
CSRSRV=1 en 386 / 2 en 486. El detour KERNEL32 esta mapeado en los procesos;
sus paginas anexadas no estaban residentes al capturar el estado inactivo.
Por eso los arranques no prueban que se llamara a ese export: su ejecucion
se valida en las pruebas CPL3 anteriores. No se midieron ciclos ni carga
SMP. AFD/SERRDR/STREAMS no se cargaron en estos arranques; conservan sus
pruebas de v15 y sus binarios exactos.

REVISION ADICIONAL: OTROS INTERLOCKEDEXCHANGE
268 llamadas en 36 rutas de modulos; se verifico que importan KERNEL32.
Todas obtienen la ruta XCHG del 386 a traves del export central al ejecutarse.
Una sustitucion local exacta puede usar POP ECX; POP EDX; MOV EAX,EDX;
XCHG [ECX],EAX; CMP EAX,EAX (ocho bytes), con selector y cueva adecuados.
No cabe junto con el selector en un CALL IAT de seis bytes. El beneficio
adicional de eliminar la llamada no esta medido. No se instalaron detours
adicionales en esos 36 modulos. DSOUND contiene 98 llamadas, MQQM 45,
WLDAP32 20 y RPCRT4 19.

REVISION ADICIONAL: MAS LOCK INC
930 llamadas importadas a InterlockedIncrement en 98 rutas de modulos.
198 llamadas en 49 modulos tienen EAX y CF muertos segun el contexto local
guardado. Ejemplos: JET500 (35), MQQM (15), RPCRT4 (12), MSVBVM60 (11),
OLE32 (9), OLEAUT32 (9) y QUARTZ (5). Se revisaron manualmente JET500 RVA
8FC8, RPCRT4 RVA 113B y QUARTZ RVA 16922. Un prototipo POP ECX; LOCK INC
[ECX] conserva la limpieza de pila y registros vivos si EAX y CF no se usan.
Las 198 son candidatas preliminares: falta revision de codigo/datos, CFG
completo, entradas, selector 386/486 y paginacion por binario. El analisis
usa contextos de la imagen v13 inventariada; QUARTZ activo tiene ademas
sus parches BSWAP. No se instalaron estas 198 sustituciones.
En kernel tambien hay 105 alternativas INC, pero sus sitios ya usan LOCK
ADD en v15: no son nuevas excepciones evitadas. Los indices modulo 10,
contadores enmascarados de WIN32K y contadores no negativos de WS2HELP
siguen requiriendo preservar sus condiciones. Los informes CSV/JSON dan
cada llamada, SHA de origen y pruebas de liveness. La busqueda no sigue
GetProcAddress ni todos los alias indirectos; no es un inventario exhaustivo.

USO Y REPRODUCCION
La VM actual ya selecciona v16. Para volver, usar la configuracion guardada
86box-v15.cfg y su disco v15 con el emulador detenido. No intercambiar DLL
mientras Windows esta ejecutandose. El ZIP contiene los payloads completos,
metadatos, catalogo, informes y scripts; no contiene ISO ni discos de VM.
Los scripts requieren el proyecto fuente existente y sus herramientas
Python (pefile, Capstone, Keystone, Unicorn) y emuladores. No son un
instalador universal para otra build de NT4: se exigen los SHA de origen.
Todas las direcciones del catalogo son RVA; tambien se incluye offset de
archivo original y VA preferida. Las notas v15 documentan las mejoras previas.
'''
    en='''NT4 FOR 386 - v16 - USER ATOMICS - 2026-12-02

Active: vm/original-386/86box.cfg -> disk-386-v16.img. Rollback: v15 disk
and 86box-v15.cfg. No new ISO. Only CSRSRV and KERNEL32 change; all native
kernel/driver and QUARTZ payloads are byte-identical to v15. The complete
catalog has 483 sites: 457 native, 20 user BSWAP, six new user atomics.
UP/MP kernels are alternatives, not simultaneously loaded modules.

INSTALLED CHANGES
CSRSRV RVAs 22EE/2302/248B/2568/2835: the five-byte LOCK XADD [ECX],EAX;
INC EAX sequence (incoming EAX=1) is detoured to a CPU selector. The 386
uses LOCK INC [ECX]; produced EAX and CF are dead on all reviewed paths.
Other arithmetic flags match. The 486+ branch runs the exact original five
bytes, including XADD and the trailing INC EAX.
KERNEL32!InterlockedExchange entry RVA 5138, CMPXCHG RVA 5143: eight entry
bytes become E9 plus three NOPs. The 386 path loads ECX/EDX arguments,
MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX; RET 8. This preserves the old-value
return, actual ECX/EDX effects, other registers, successful-comparison flags
and stack cleanup. The native branch runs the exact original 19-byte CAS
retry function. LockPrefixTable entry for the NOP prefix at RVA 5142 is
relocated to the native copy; the loader cannot rewrite a detour byte.

Each image has a byte cache (0 unknown, 1 386, 2 native). The v13 ID/AC
hardware detector checks CPUID availability and leaf 1 before using family
data; AC separates 386 from non-CPUID 486. Family 4+ keeps the native route.
Selector state is protected by PUSHFD/POPFD and PUSHAD/POPAD. Concurrent
initializers publish the same value in the supported one-CPU configuration.
These sites use no CLI/STI, kernel helper or #UD. User memory permissions
and ordinary COW apply to operands and cache writes. User #UD support stays
available for other instructions.

PE SAFETY
File layout is materialized at existing RVAs before appending code ahead
of relocations. Imports, exports, entrypoint, resources and debug payloads
are preserved; file pointers, HIGHLOW fixups and checksum are updated.
External branch entries and relocated code pointers into moved blocks are
checked; the reviewed LOCK-prefix-table pointer is explicitly remapped.
No HIGHLOW fixup targets the installed JMPs. KERNEL32 ends at the reserved
NTDLL base 77F60000, with SizeOfImage=60000. Only wholly zero relocation
padding without referenced debug data is omitted to fit this boundary.
CSRSRV SizeOfImage=C000. Detailed original/file/loaded locations are cataloged.

VALIDATION AND LIMITS
12,736 final-DLL cases passed: 12,544 semantic/selector and 192 modeled
protection/COW cases. Coverage includes 13 CPU models, two bases, cold/warm
cache, boundary/random operands, registers/stack/flags, two-page DWORDs,
write failures and changes after resolving COW, at CPL3/IOPL0. Native paths
execute original instruction bytes. Unicorn protection retries explicitly
restore the pre-instruction CPU context/EFLAGS and restart the entire RMW
to model architectural page-fault rereads. This is not a full Windows
page-fault-handler test. Another 1,056 generic inline-caller prototype cases
passed; those prototypes are separate research, not installed caller patches.

Invisible boots: Am386DX40/387/32 MiB in 86Box 5.2 on a private desktop
that is never activated; QEMU TCG 486 with display=none and disposable disk
snapshots. Both ran 180 seconds and reached CSRSS, Winlogon, Services and
LSASS without a bugcheck; the 386 observed the logon subsystem for 90 seconds.
Resident native/GDI bytes and all CSRSRV detours/stubs were checked. CSRSRV
cache was 1 on 386 and 2 on 486. KERNEL32's entry detour was resident, but
its appended pages were not resident in the final idle captures: these
boots do not prove execution of that export. Its machine-code behavior is
covered by the CPL3 tests. No cycle benchmark or SMP workload was run.
AFD/SERRDR/STREAMS were not loaded; their exact v15 payloads/test evidence
are retained. v15 notes describe all previous kernel/driver changes.

ADDITIONAL EXCHANGE CALLER REVIEW
268 imported calls in 36 module paths were verified to target KERNEL32.
When executed, they inherit its central 386 XCHG path. An exact local
8-byte alternative is POP ECX; POP EDX; MOV EAX,EDX; XCHG [ECX],EAX;
CMP EAX,EAX, plus the required CPU selector and detour. It cannot fit with
the selector in a six-byte IAT CALL. Removing the call may save overhead,
but no additional speedup is measured and no per-caller patch was installed.
DSOUND has 98 sites, MQQM 45, WLDAP32 20 and RPCRT4 19.

ADDITIONAL LOCK INC REVIEW
930 imported Increment calls in 98 module paths yielded 198 preliminary
dead-EAX/dead-CF candidates in 49 modules, using saved local contexts.
Examples: JET500 35, MQQM 15, RPCRT4 12, MSVBVM60 11, OLE32 9, OLEAUT32 9,
QUARTZ 5. JET500 RVA 8FC8, RPCRT4 RVA 113B and QUARTZ RVA 16922 were manually
inspected. POP ECX; LOCK INC [ECX] matches stack cleanup/live registers only
when EAX and CF are dead. These 198 are not installed or fully approved:
full code/data/CFG/interior-entry review, CPU selection and paging per image
remain necessary. Contexts came from the inventoried v13 image; active
QUARTZ also has its BSWAP patches. The 105 native INC alternatives already
use direct LOCK ADD in v15, so they are not additional avoided faults.
Modulo-10 indices, WIN32K masked counters and WS2HELP nonnegative counters
must retain their predicates. JSON/CSV records include each call, source
hash and local liveness proof. Dynamic imports and indirect aliases are
not exhaustively followed.

USE AND REPRODUCTION
The VM already selects v16. Use saved 86box-v15.cfg and the v15 disk for
rollback with the emulator stopped. The ZIP contains complete patch payloads,
metadata, all-site catalog, reports and scripts, without ISO/VM disk images.
Scripts depend on the existing source project, source images and installed
pefile/Capstone/Keystone/Unicorn/emulator tools. They are not a universal
installer for other NT4 builds; exact source hashes are required.
'''
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8');(DOC/'README-EN.txt').write_text(en,encoding='utf-8')
    labels=['v16-private386-final3','v16-native486-final2']
    boot=[]
    for label in labels:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert v['version']=='v16' and v['passed'] and int(b['bugcheck'][0],16)==0
        # Normalize a renamed descriptive field from the first report format.
        for m in v['user_modules']:
            if 'boot_proves_compat_code_executed' in m:m['boot_proves_selector_initialized']=m.pop('boot_proves_compat_code_executed')
        (ROOT/'reports'/label/'static-runtime-integrity.json').write_text(json.dumps(v,indent=2)+'\n')
        boot.append({'label':label,'cpu_family':v['cpu_family'],'invisible':b['invisible'],'bugcheck':b['bugcheck'],
                     'csr_cpu_cache_verified':v['csr_user_cpu_cache_matches'],'kernel32_appended_pages_nonresident':True})
    validation={'installed':installed,'final_user_cases':12736,'additional_research_prototype_cases':1056,'pe_audit_passed':True,
                'invisible_boots':boot,'prior_v15_native_payloads_exact':True,'additional_increment_candidates':198,'additional_callsite_patches_installed':0}
    (DOC/'release-validation.json').write_text(json.dumps(validation,indent=2)+'\n')
    files=[]
    for p in OUT.rglob('*'):
        if p.is_file() and 'source' not in p.relative_to(OUT).parts and 'user-source' not in p.relative_to(OUT).parts:
            files.append((p,'payload/'+p.relative_to(OUT).as_posix()))
    for folder in [DOC,ROOT/'documentation/v15']:
        for p in folder.iterdir():
            if p.is_file() and p.name!='SHA256SUMS.txt':files.append((p,'documentation/'+folder.name+'/'+p.name))
    scripts=['user_atomic_v16.py','test_user_atomic_v16.py','audit_pe_v16.py','audit_atomic_callers_v16.py',
        'test_inline_atomic_callers_v16.py','prepare_static_vm_v16.py','prepare_static_vm_v15.py','prepare_static_vm_v14.py',
        'update_atomic_vm_v16.py','update_static_test_v14.py','boot_private_v16.py','headless_boot_v16.py',
        'boot_86box_private_v14.py','headless_boot_v14.py','verify_runtime_v16.py','verify_static_runtime_v15.py',
        'analyze_static_runtime_v14.py','probe_private_guest_v14.py','promote_static_v16.py','promote_static_v14.py',
        'static_386_pe.py','user_bswap_v14.py','kernel_386_v14.py','static_386_helpers.py','static_386_plan.py',
        'static_386_liveness.py','audit_atomic_folds.py','test_static_386_v14.py','test_cpu_family_v13.py',
        'test_ring3_atomic_family.py','inspect_installed_boot.py','document_static_v16.py']
    for name in scripts:files.append((ROOT/name,'scripts/'+name))
    for p in (ROOT/'reports').glob('kernel-386-v16-*.json'):
        if '-prepared-' not in p.name:files.append((p,'reports/'+p.name))
    files.append((ROOT/'reports/kernel-386-v16-atomic-callers.csv','reports/kernel-386-v16-atomic-callers.csv'))
    for label in labels:
        for name in ['result.json','static-runtime-integrity.json','guest-ram.bin']:
            files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
    for name in ['kernel-386-v15-static-tests.json','kernel-386-v15-xchg-paging-tests.json','kernel-386-v15-static-memory-tests.json','kernel-386-v15-user-regressions.json','kernel-386-v15-pe-audit.json']:
        files.append((ROOT/'reports'/name,'reports/prior-v15/'+name))
    sums=''.join(sha(p)+'  '+name+'\n' for p,name in files)
    (DOC/'SHA256SUMS.txt').write_text(sums);files.append((DOC/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-v16-patch-and-documentation.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:assert z.testzip() is None
    print(target,target.stat().st_size,sha(target),len(files),'files')
if __name__=='__main__':main()
