"""Bilingual v17 release with all source locations, proofs, payloads and evidence."""
from pathlib import Path
import json,hashlib,csv,sys,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v17';DOC=ROOT/'documentation/v17'
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DOC.mkdir(exist_ok=True)
    installed=json.loads((ROOT/'reports/kernel-386-v17-installed.json').read_text())
    review=json.loads((ROOT/'reports/kernel-386-v17-increment-review.json').read_text())
    tests=json.loads((ROOT/'reports/kernel-386-v17-increment-tests.json').read_text())
    quartz=json.loads((ROOT/'reports/kernel-386-v17-user-bswap-tests.json').read_text())
    total=sum(tests[k] for k in ['semantic_cases','cpu_selector_cases','protection_cases'])+sum(x['cases'] for x in quartz)
    assert tests['passed'] and total==51696 and review['accepted_path_sites']==198
    rows=json.loads((ROOT/'documentation/v16/instruction-sites.json').read_text());new=[];modules=[]
    for path in sorted((OUT/'user').glob('*.increment.json')):
        m=json.loads(path.read_text());p=pefile.PE(str(OUT/'user-source'/m['name']));q=pefile.PE(str(OUT/'user'/m['name']))
        assert sha(OUT/'user'/m['name'])==m['output_sha256'];modules.append(m)
        for old in rows:
            if old['module']==m['name']:old['output_sha256']=m['output_sha256']
        for guest in m['guest_paths']:
            for op in m['operations']:
                a=op['rva'];r={'module':m['name'],'mode':'user','guest_path':guest,
                    'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
                    'original_instruction_rva':hex(a),'original_file_offset':hex(p.get_offset_from_rva(a)),
                    'original_preferred_va':hex(m['base']+a),'original_bytes':op['original_bytes'],
                    'original_instruction':'call KERNEL32!InterlockedIncrement via IAT',
                    'strategy':op['optimization'],'patch_entry_rva':hex(a),'patch_entry_bytes':q.get_data(a,6).hex(),
                    'stub_rva':hex(op['stub_rva']),'native_instruction_rva':hex(op['native_rva']),
                    'compat_xchg_rva':'','compat_lock_inc_rva':hex(op['compat_atomic_rva']),
                    'assembly':op['asm'],'liveness_proof':{'eax':op['eax_liveness_proof'],'cf':op['cf_liveness_proof']},
                    'reachability':op['reachability'],'iat_rva':hex(op['iat_rva'])}
                new.append(r)
    assert len(new)==198;rows+=new;assert len(rows)==681
    for name,data in [('instruction-sites',rows),('increment-sites',new)]:
        (DOC/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        with (DOC/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
            fields=[k for k in data[0] if k not in ['assembly','liveness_proof']]
            w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(data)
    es='''NT4 PARA 386 - v17 - LLAMADAS INTERLOCKEDINCREMENT - 2026-12-02

ESTADO Y ALCANCE
Activa: vm/original-386/86box.cfg -> disk-386-v17.img.
Respaldo inmediato: disk-386-v16.img y 86box-v16.cfg. No se genero otra ISO.
Se integran los 198 candidatos en 49 rutas de archivo: 48 binarios diferentes
y 197 sitios de codigo unicos; XENROLL.DLL tiene dos copias identicas en
ubicaciones distintas. Se verificaron ambas copias instaladas. El catalogo
completo tiene 681 filas, incluidas las mejoras anteriores y las alternativas
UP/MP que no se cargan simultaneamente.
Los nueve payloads nativos y las DLL CSRSRV/KERNEL32 son identicos a v16.
QUARTZ recibe cinco sustituciones nuevas y conserva sus 20 BSWAP anteriores.
Las notas v16 y v15 describen los cambios previos del sistema e instalador.

REVISION DE LOS 198 SITIOS
Se vuelve a leer cada binario de la VM v16 actual y se exige su SHA exacto.
Se indexa todo el codigo ejecutable, excluyendo los metadatos PE conocidos.
Se recorre el flujo directo desde entrypoint, exports y destinos de punteros
de codigo con relocaciones (vtables, callbacks y tablas de funciones).
Los destinos reales de saltos/llamadas se decodifican de nuevo si el barrido
lineal perdio un limite de instruccion al atravesar datos embebidos.
80 sitios son alcanzables desde entrypoint/exports por flujo directo y 118
desde raices de codigo referenciadas por punteros. No se presume que cualquier
byte en .text sea codigo. En MSVBVM50 se confirma la cadena ThunderRT5Main
en EA98..EAA6 y el PUSH de su direccion en EA6F: sus bytes no son un salto.
Tambien se resuelve la entrada D008 y la llamada de incremento D0C5.

Cada sitio debe ser exactamente CALL [IAT] de seis bytes, con importacion
KERNEL32!InterlockedIncrement y un unico HIGHLOW en CALL+2. Se comprueban
todos los saltos/llamadas directos, exports y punteros HIGHLOW contra el
interior de esos seis bytes. Desde la continuacion se demuestra que EAX y
CF se sobrescriben en todos los caminos antes de leerse, sin suponer que
una llamada o retorno elimine un registro. Las pruebas se guardan por sitio.
No se afirma resolver exhaustivamente saltos indirectos calculados en tiempo
de ejecucion, codigo generado o binarios modificados fuera de estos SHA.

CODIGO INSTALADO
El CALL FF 15 xx xx xx xx se sustituye por E9 rel32 y NOP. Se elimina su
HIGHLOW original y se crea otro en el operando de la copia nativa del CALL.
El selector conserva los flags del llamador con PUSHFD/POPFD y usa una cache
de un byte por DLL: 0=sin inicializar, 1=386, 2=nativo. El detector ID/AC/CPUID
es el ya validado en v16; CPUID solo se ejecuta cuando esta disponible.
En QUARTZ se reutilizan su cache e inicializador BSWAP existentes.

386: POP ECX; LOCK INC DWORD PTR [ECX]; JMP a CALL+6.
La pila contiene el puntero que preparaba el llamador. POP ECX reproduce el
ECX final del export y su limpieza stdcall de cuatro bytes. LOCK INC realiza
la operacion atomica de memoria. El nuevo valor EAX y CF se pueden descartar
solo por las pruebas anteriores; los otros flags aritmeticos coinciden con
XADD seguido de INC EAX del export de esta build. Los demas registros se
conservan. No se usa CLI/STI, helper de kernel ni #UD en estos 198 sitios.

486 y superiores: se restaura el estado del selector y se ejecuta el CALL IAT
original trasladado, que llama al export nativo, retorna y salta a CALL+6.
Se conserva su resultado EAX, registros, flags y limpieza de pila completos.
Las demas llamadas InterlockedIncrement no se modifican: pueden necesitar
el valor devuelto. La emulacion #UD de usuario se mantiene para otros sitios.

PE, MEMORIA Y UBICACION
Se conservan imports, exports, entrypoint, recursos y datos debug. Se ajustan
punteros de archivo, relocaciones y checksum. El layout se materializa a RVAs
existentes cuando hace falta; datos BSS quedan materializados como ceros.
Todo byte anterior de secciones se conserva salvo los CALL admitidos, los
campos de metadata actualizados y el relleno verificado de DPSERIAL.
Cada imagen final cabe dentro de su reserva anterior redondeada a 64 KiB.
Para DPSERIAL no se aumenta SizeOfImage: cache, detector y stub se ubican
en relleno originalmente vacio EA00..EAC8, antes de .reloc en F000. Se
comprueba que no hay directorios, relocaciones ni punteros HIGHLOW originales
a esa zona. Asi no invade DPLAY, cuya base preferida es 76EB0000.
El BSWAP de WLDAP/ASYCFILT que antes resulto ser datos no se modifica;
esos modulos reciben solo sus llamadas INC demostradas como codigo.

PRUEBAS NUEVAS: 51.696 CASOS
37.824 comparaciones de semantica de los 197 sitios de codigo unicos contra
los 17 bytes reales de KERNEL32!InterlockedIncrement de la build instalada.
2.496 casos de selector en 13 perfiles CPU y dos bases de carga.
9.456 casos de proteccion: COW con cambio del valor antes del reinicio,
operandos de dos paginas, cache fria/caliente, escritura denegada y memoria
ausente. Se ejecutan CPL3/IOPL0; las rutas 386 y 486 se prueban en cada sitio.
La referencia usa el CALL real y el cuerpo XADD/INC/RET 4 del export; se
comparan memoria, pila, registros vivos y flags. La ruta nativa compara
tambien EAX y CF completos. Solo la ruta 386 aplica la liveness demostrada.
Otros 1.920 casos vuelven a comprobar los 20 BSWAP de QUARTZ despues de
extender su binario y reutilizar el selector.
Unicorn modela ID/AC/CPUID y la resolucion de fallos de proteccion/COW. Se
restaura el contexto/EFLAGS previo y se reinicia toda la instruccion RMW.
No es una ejecucion del manejador completo de paginas de Windows ni un
benchmark de ciclos/SMP. El PC de excepcion puede estar en el trampolin.

ARRANQUES INVISIBLES
386: 86Box 5.2, Am386DX40, 387, 32 MiB, escritorio privado nunca activado.
486: QEMU TCG, display=none, discos de prueba con snapshots descartables.
Ambos llegan a CSRSS, Winlogon, Services, LSASS y demas servicios sin BSOD.
El 386 se observa 210 segundos, incluidos 90 despues del inicio del subsistema
de logon; la prueba 486 tambien dura 210 segundos. Se verifican los bytes
residentes del kernel/GDI y CSRSRV, con cache 1/2 segun la CPU.
Se detectan cinco modulos INC modificados en las listas de carga del 386 y
siete en el 486, con 24 y 33 rangos presentes exactos, respectivamente.
Las paginas nuevas de sus selectores no estaban presentes al capturar el
estado inactivo: estos arranques no prueban la ejecucion individual de los
198 sitios. Cada sitio tiene las pruebas CPL3 anteriores. La lectura de
usuario exige PTE hardware-present: no interpreta un PTE software/prototipo
como una direccion de RAM. Los informes distinguen modulos no observados y paginas
no presentes. El resto de los drivers conserva sus pruebas previas v15/v16.

USO Y REPRODUCCION
La VM actual ya apunta al disco v17. Para volver, usar la configuracion
86box-v16.cfg y su disco v16 con el emulador detenido. El ZIP contiene los
payloads completos, catalogos CSV/JSON, pruebas de liveness, metadatos,
informes, capturas de RAM de prueba y scripts; no contiene ISO ni discos.
Los scripts requieren el proyecto fuente existente, sus imagenes y las
bibliotecas/emuladores instalados. No son un instalador universal para
otras builds: se requieren los SHA exactos de entrada. Todas las posiciones
son RVA; se incluyen offset de archivo fuente y VA preferida.
'''
    en='''NT4 FOR 386 - v17 - INTERLOCKEDINCREMENT CALLERS - 2026-12-02

Active: vm/original-386/86box.cfg -> disk-386-v17.img. Immediate rollback:
disk-386-v16.img and 86box-v16.cfg. No new ISO. All 198 reviewed path-sites
are integrated into 49 file paths: 48 distinct binaries and 197 distinct
code sites. XENROLL has two identical installed copies, both hash-verified.
The complete catalog has 681 rows including earlier patches and alternative
UP/MP kernels that are not loaded simultaneously. Native payloads and
CSRSRV/KERNEL32 are byte-identical to v16. QUARTZ keeps its 20 BSWAP patches
and receives five new Increment detours. Previous notes cover earlier work.

DEEP REVIEW
Each source was reread from the active v16 image and hashed. The whole
executable image is indexed with known PE metadata excluded. Direct CFG
traversal starts at entrypoint, exports and relocated code-pointer targets
(vtables/callback/function tables). Real branch/call destinations are decoded
again where embedded data caused linear decoding to lose alignment.
80 path-sites have entry/export-direct reachability; 118 have address-taken
code roots. MSVBVM50's ThunderRT5Main string at EA98..EAA6 and its relocated
PUSH at EA6F prove the apparent interior JB is data. The D008 entry leading
to D0C5 is also resolved. No arbitrary .text bytes are assumed to be code.
Each admitted instruction is an exact six-byte absolute IAT CALL importing
KERNEL32!InterlockedIncrement, with one HIGHLOW at CALL+2. All indexed direct
edges, exports and HIGHLOW code pointers are checked for interior entries.
EAX and CF are proved overwritten on every continuation path before a read,
without assuming a call/return kills a register. Per-site proofs are saved.
Computed indirect jumps, generated/self-modified code and other source hashes
are outside the exhaustive claims of this static analysis.

EMITTED CODE AND CPU SELECTION
The original FF 15 CALL becomes E9 rel32 plus NOP. Its operand HIGHLOW is
removed and recreated at the exact native CALL copy. PUSHFD/POPFD protects
caller flags around the cached selector (0 unknown, 1 386, 2 native). The
validated v16 ID/AC/CPUID detector only executes CPUID when supported.
QUARTZ shares its existing BSWAP selector/cache.
386: POP ECX; LOCK INC DWORD PTR [ECX]; JMP CALL+6. The incoming argument
pointer is popped into ECX, reproducing the actual export's ECX and four-byte
stdcall cleanup. Old/new EAX and CF differences are allowed only by the
all-path dead-output proofs; all other arithmetic flags match the original
XADD/INC EAX sequence. Other registers are preserved. No CLI/STI, kernel
helper or #UD is used for these sites.
486+: restore selector state, execute the relocated original IAT CALL to
the native export, then jump to CALL+6. Full EAX, flags, volatile-register
effects and stack cleanup are preserved. Other Increment calls are retained
because callers may need the returned value. User #UD remains for other sites.

PE AND PLACEMENT
Imports/exports/entrypoint/resources/debug payloads are preserved; file
pointers, fixups and checksum are updated. File layout is materialized at
unchanged RVAs as needed, including zero BSS. Previous section bytes remain
unchanged except admitted CALLs, metadata fields and verified DPSERIAL padding.
All images fit their previous allocation rounded to 64 KiB. DPSERIAL uses
verified all-zero padding EA00..EAC8 before .reloc at F000, with no old
directory, HIGHLOW or relocated pointer references. SizeOfImage does not
grow into DPLAY's preferred base 76EB0000. WLDAP/ASYCFILT's previously rejected
BSWAP data lookalikes are untouched; only their reviewed Increment calls change.

FINAL VALIDATION: 51,696 CASES
37,824 semantic cases for all 197 unique emitted sites; 2,496 CPU selector
cases across 13 profiles/two bases; 9,456 protection cases (COW with changes
before full RMW restart, crossing DWORDs, cold/warm cache, denied writes and
unmapped operands). CPL3/IOPL0 is used. Every site runs both 386 and native
486 routes. The reference executes a real CALL and the installed export's
exact 17-byte XADD/INC/RET 4 body. Memory, stack, live registers and flags
match; native EAX/CF match fully. Only the 386 comparison applies the proven
dead-output mask. Another 1,920 cases recheck QUARTZ's existing 20 BSWAP sites.
Unicorn models CPU feature mutability and protection/COW fault resolution,
restoring pre-instruction context/EFLAGS and restarting the whole RMW.
This is not full Windows page-fault-handler execution, a cycle benchmark or
an SMP workload. Exception PCs may point into emitted trampolines.

INVISIBLE BOOTS
86Box 5.2 Am386DX40/387/32 MiB runs on a private desktop never activated;
QEMU TCG 486 uses display=none and disposable disk snapshots. Both reach
CSRSS, Winlogon, Services, LSASS and other services without a bugcheck.
Each runs 210 seconds; the 386 observes the logon subsystem for 90 seconds.
Resident kernel/GDI/CSRSRV bytes and CSRSRV CPU caches 1/2 are verified.
Five modified Increment modules are found in 386 loader lists, seven in
486 lists; 24/33 hardware-present byte ranges match. Their appended selector
pages were not present in the final idle captures, so these boots do not
prove individual execution of the 198 new sites. All sites have separate
CPL3 tests. User-memory capture reads require hardware-present PTEs, avoiding
software/prototype-PTE misinterpretation. Unobserved modules/nonresident pages
are explicitly listed. Earlier unchanged drivers retain v15/v16 evidence.

USE AND REPRODUCTION
The VM already selects v17. With the emulator stopped, use saved
86box-v16.cfg and its v16 disk for rollback. The ZIP includes full payloads,
CSV/JSON catalogs, liveness proofs, metadata, reports, test RAM captures and
scripts, without ISO or VM disk images. Scripts depend on the existing
source project/images and installed libraries/emulators; exact source hashes
are required and no universal installer for other NT4 builds is provided.
Addresses are RVAs, with source file offsets and preferred VAs also cataloged.
'''
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8');(DOC/'README-EN.txt').write_text(en,encoding='utf-8')
    summary={'version':'v17','installed':installed,'candidate_sites':198,'admitted_sites':198,
        'unique_code_sites':197,'binary_modules':48,'module_paths':49,'new_increment_cases':49776,
        'quartz_regression_cases':1920,'total_new_cases':total,'native_486_plus_preserved':True,
        'runtime':{label:json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text()) for label in ['v17-private386-final','v17-native486-final']}}
    (DOC/'release-validation.json').write_text(json.dumps(summary,indent=2)+'\n')
    files=[]
    for p in OUT.rglob('*'):
        if p.is_file() and not {'source','user-source'}.intersection(p.relative_to(OUT).parts):files.append((p,'payload/'+p.relative_to(OUT).as_posix()))
    for folder in [DOC,ROOT/'documentation/v16',ROOT/'documentation/v15']:
        for p in folder.iterdir():
            if p.is_file() and p.name!='SHA256SUMS.txt':files.append((p,'documentation/'+folder.name+'/'+p.name))
    for p in (ROOT/'reports').glob('kernel-386-v17-*.json'):
        if '-prepared-' not in p.name and '-progress' not in p.name:files.append((p,'reports/'+p.name))
    for label in ['v17-private386-final','v17-native486-final']:
        for name in ['result.json','static-runtime-integrity.json','guest-ram.bin']:files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
    scripts=['audit_increment_v17.py','user_increment_v17.py','test_increment_v17.py','test_quartz_v17.py',
        'audit_pe_v17.py','prepare_vm_v17.py','boot_private_v17.py','headless_boot_v17.py','verify_runtime_v17.py',
        'promote_vm_v17.py','document_v17.py','static_386_pe.py','static_386_plan.py','static_386_liveness.py',
        'static_386_helpers.py','audit_atomic_folds.py','user_bswap_v14.py','kernel_386_v14.py','kernel_stage1.py',
        'test_static_386_v14.py','test_cpu_family_v13.py','test_ring3_atomic_family.py','test_user_bswap_v14.py',
        'inspect_installed_boot.py','prepare_static_vm_v14.py','promote_static_v14.py','boot_86box_private_v14.py',
        'headless_boot_v14.py','probe_private_guest_v14.py','verify_runtime_v16.py','verify_static_runtime_v15.py','analyze_static_runtime_v14.py']
    files += [(ROOT/name,'scripts/'+name) for name in scripts]
    (DOC/'SHA256SUMS.txt').write_text(''.join(sha(p)+'  '+name+'\n' for p,name in files));files.append((DOC/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-v17-patch-and-documentation.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:assert z.testzip() is None
    print(target,target.stat().st_size,sha(target),len(files),'files')
if __name__=='__main__':main()
