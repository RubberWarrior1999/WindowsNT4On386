"""Bilingual ADD release and separate CAS review, with the full 830-site catalog."""
from pathlib import Path
import sys,json,csv,hashlib,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v19';DOC=ROOT/'documentation/v19'
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DOC.mkdir(exist_ok=True)
    installed=json.loads((ROOT/'reports/kernel-386-v19-installed.json').read_text())
    review=json.loads((ROOT/'reports/kernel-386-v19-exchangeadd-review.json').read_text())
    cas=json.loads((ROOT/'reports/kernel-386-v19-compareexchange-review.json').read_text())
    castest=json.loads((ROOT/'reports/kernel-386-v19-compareexchange-tests.json').read_text())
    add=json.loads((ROOT/'reports/kernel-386-v19-exchangeadd-tests.json').read_text())
    inc=json.loads((ROOT/'reports/kernel-386-v19-prior-fax-inc-tests.json').read_text())
    keys=['semantic_cases','cpu_selector_cases','protection_cases'];nadd=sum(add[k] for k in keys);ninc=sum(inc[k] for k in keys)
    assert add['passed'] and inc['passed'] and (nadd,ninc)==(6388,1012) and castest['passed']
    m=json.loads((OUT/'user/faxsvc.exe.exchangeadd.json').read_text());p=pefile.PE(str(OUT/'user-source/faxsvc.exe'));q=pefile.PE(str(OUT/'user/faxsvc.exe'))
    assert sha(OUT/'user/faxsvc.exe')==m['output_sha256']
    rows=json.loads((ROOT/'documentation/v18/instruction-sites.json').read_text());new=[]
    for r in rows:
        if r['module']=='faxsvc.exe':r['output_sha256']=m['output_sha256']
    for op in m['operations']:
        a=op['rva'];new.append({'module':m['name'],'mode':'user','guest_path':m['guest_path'],
            'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],'original_instruction_rva':hex(a),
            'original_file_offset':hex(p.get_offset_from_rva(a)),'original_preferred_va':hex(m['base']+a),
            'original_bytes':op['original_bytes'],'original_instruction':'call KERNEL32!InterlockedExchangeAdd via IAT',
            'strategy':op['optimization'],'patch_entry_rva':hex(a),'patch_entry_bytes':q.get_data(a,6).hex(),
            'stub_rva':hex(op['stub_rva']),'native_instruction_rva':hex(op['native_rva']),
            'compat_lock_add_rva':hex(op['compat_atomic_rva']),'assembly':op['asm'],
            'liveness_proof':{'eax':op['eax_liveness_proof'],'callee_summaries':op['callee_summaries']},
            'flags_equivalence':'All defined ADD/XADD flags match; no dead-CF assumption.', 'iat_rva':hex(op['iat_rva'])})
    rows+=new;assert len(rows)==830
    for name,data in [('instruction-sites',rows),('exchangeadd-sites',new)]:
        (DOC/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        with (DOC/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
            cols=list(dict.fromkeys(k for r in data for k in r if k not in ['assembly','liveness_proof']))
            w=csv.DictWriter(f,cols,extrasaction='ignore');w.writeheader();w.writerows(data)
    for name,data in [('exchangeadd-review',review['sites']),('compareexchange-review',cas['sites'])]:
        with (DOC/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
            cols=['module','guest_path','rva_hex','accepted','approved_direct_replacement','reasons','reason','classification','source_sha256']
            w=csv.DictWriter(f,cols,extrasaction='ignore');w.writeheader()
            for r in data:w.writerow(dict(r,reasons=' | '.join(r.get('reasons',[]))))
    es='''NT4 PARA 386 - v19 - EXCHANGEADD Y REVISION COMPAREEXCHANGE - 2026-12-02

ESTADO
Activa: vm/original-386/86box.cfg -> disk-386-v19.img.
Respaldo: disk-386-v18.img y 86box-v18.cfg. No se genero otra ISO.
Solo cambia FAXSVC.EXE; 64 binarios de payload anteriores son identicos a v18.
El catalogo completo tiene 830 filas, incluidas las alternativas UP/MP y
las copias en distintas rutas documentadas en versiones anteriores.

INTERLOCKEDEXCHANGEADD: CUATRO CAMBIOS INSTALADOS
Ocho llamadas revisadas en los binarios actuales. FAXSVC.EXE admite cuatro
reemplazos: RVA 6B6B, 6B81, 9480 y 9491. Las otras cuatro, en RPCSS (D899,
1238F), RPCRT4 (10650) y SECURITY (36D8), guardan el valor anterior devuelto
en EAX; conservan la llamada original y sus binarios no cambian.
Se exige CALL [IAT] de seis bytes, importacion exacta KERNEL32, SHA de origen,
relocacion HIGHLOW en CALL+2 y ausencia de entradas conocidas al interior.
El flujo se comprueba desde entrypoint, exports y punteros de codigo.

386: POP ECX; POP EAX; LOCK ADD DWORD PTR [ECX],EAX; JMP CALL+6.
Se consumen puntero y sumando de la pila, reproduciendo ECX y la limpieza
stdcall de ocho bytes. EDX y los demas registros se conservan. EAX contiene
el sumando al salir, mientras el export original devuelve el valor anterior:
solo se admite porque ese valor no se consume. ADD y XADD producen los
mismos flags definidos, incluido CF; aqui no se necesita descartar CF.
El export de referencia esta en KERNEL32 RVA 5160 y tiene 15 bytes, con
MOV ECX,[ESP+4]; MOV EAX,[ESP+8]; NOP; XADD [ECX],EAX; RET 8.

En 486 y superiores se ejecuta el CALL IAT original trasladado, con todos
sus efectos, valor devuelto y flags. Se reutiliza la cache/inicializador
de FAXSVC que ya servia a sus cuatro INC: ID/AC/CPUID, 1=386, 2=nativo,
0=sin inicializar. Se preserva el estado del selector; no hay CLI/STI,
helper de kernel ni #UD en los cuatro caminos ADD compatibles nuevos.

PRUEBA DE QUE EAX SE DESCARTA
En 6B6B y 9480, el propio llamador sobrescribe EAX antes de leerlo.
En 6B81 y 9491 aparece antes otra llamada. No se presume que cualquier
CALL mate EAX por convencion ABI: se resuelve el import y se prueba sobre
el codigo real de la funcion llamada que EAX se define en todos sus caminos
antes de cualquier lectura. EnterCriticalSection reenvia a NTDLL!
RtlEnterCriticalSection (RVA 7600); CreateFileW se resuelve en KERNEL32
RVA 10B9A. Se guardan SHA, entradas y pruebas del flujo de ambos destinos.
Esas pruebas permiten tratar las llamadas concretas como definiciones de
EAX independientes de su valor entrante. No se extiende la regla a otros
imports, codigo generado o hooks que cambien las funciones revisadas.

PE Y CONSERVACION
El CALL original se reemplaza por E9 rel32 y NOP. Su HIGHLOW se elimina del
operando sobrescrito y se recrea en la copia nativa. Todas las otras
relocaciones se conservan. Se verifican imports, entrypoint, checksum,
datos debug, ausencia de metadatos en las ventanas y la reserva anterior
redondeada a 64 KiB. Los cuatro INC anteriores y sus stubs son identicos
a v18; se actualiza su metadata con el SHA final de FAXSVC. Los demas
payloads nativos y de usuario se comparan byte a byte con v18.

INTERLOCKEDCOMPAREEXCHANGE: REVISION SEPARADA
Se vuelven a revisar las 13 llamadas actuales en MQLOGMGR, WS2HELP, RPCSS,
RPCRT4, RPCLTSCM y GDI32. No se aprobo una sustitucion directa nueva.
MQLOGMGR/RPCSS/RPCRT4 inicializan punteros o handles solo si son NULL;
WS2HELP inserta/reemplaza/retira entradas solo si coinciden; RPCLTSCM usa
el centinela -1 y GDI32 adquiere un propietario solo si no existe otro.
Incluso si se descarta EAX, hay que conservar esa condicion de escritura.

Los dos bucles de WS2HELP en RVA 1F77/1FEC incrementan solo mientras el
contador no es negativo. Si otro escritor instala un centinela negativo
tras la lectura, CAS falla y vuelve a comprobar; LOCK INC lo modificaria.
RPCRT4 RVA 2FAD9 publica un nodo cuyo next depende de la cabeza observada:
si cambia la cabeza, CAS repite tambien la escritura next. Un XCHG con
next calculado antes puede perder un nodo; escribir next despues publica
un nodo incompletamente enlazado. CMP/JNE/MOV tampoco es atomico frente
a una escritura entre la comparacion y MOV. BTS/BTR/BTC no implementan
una comparacion condicional de un puntero DWORD completo.

Se conserva la implementacion CAS existente: compatibilidad por excepcion
de usuario en el 386 y CMPXCHG nativo en 486+. No se introduce CLI/STI en
Ring 3, un CAS generico no atomico ni un protocolo de bloqueo nuevo.
KERNEL32 y el kernel no cambian. Esto es una conclusion sobre los sitios
revisados y las sustituciones directas, no una imposibilidad de implementar
CAS mediante otros mecanismos coordinados. Resolucion dinamica y todos
los escritores arbitrarios quedan fuera de una prueba exhaustiva.

VALIDACION NUEVA
ADD: 6.144 casos de semantica, 52 de selector y 192 de proteccion = 6.388.
INC de FAXSVC: 1.012 casos de regresion. Total instalado: 7.400 casos nuevos.
Se ejecutan los binarios finales en CPL3/IOPL0, dos bases, ambos caminos
CPU, 13 perfiles de detector y cache fria/caliente. Se cruzan 24 valores
del contador con ocho sumandos, incluidos 0, 1, -1, limites de signo,
7, -7 y 87654321. Se comparan todos los flags, memoria, registros vivos
y pila; la ruta nativa conserva tambien EAX completo. Las pruebas incluyen
COW con cambio del operando antes de reiniciar toda la instruccion, DWORD
de dos paginas, escritura denegada y memoria ausente. La resolucion de
fallos e ID/AC/CPUID se modelan en Unicorn; no son el manejador completo
de paginas de Windows ni un benchmark de ciclos o SMP.

CAS: 512 casos de referencia ejecutan el export original de 19 bytes en
RVA 514C. Cuatro contraejemplos ejecutan XCHG o CMP/MOV incorrectos; dos
modelan los protocolos WS2HELP y RPCRT4. CLI/STI en CPL3/IOPL0 producen #GP.
Son pruebas de rechazo y de la referencia, no un reemplazo CAS instalado.

ARRANQUES INVISIBLES
86Box 5.2 Am386DX40/387/32 MiB, escritorio privado nunca activado: 180 s,
incluidos 90 tras iniciar el subsistema de logon. QEMU TCG 486 con display
none y snapshots: 240 s. Ambos llegan a Winlogon, CSRSS, Services y LSASS
sin BSOD. Se verifican kernel/GDI/CSRSRV y rangos INC/DEC residentes.
FAXSVC no se observo ejecutandose: estos arranques son de regresion del
sistema, no una carga de fax. Los cuatro sitios nuevos se validan con las
pruebas CPL3; no se afirma su ejecucion en los arranques. Las paginas de
usuario se leen solo si estan hardware-present, documentando ausencias.

PAQUETE
Incluye payloads completos, catalogos CSV/JSON de 830 sitios, decisiones
ADD/CAS, pruebas de flujo, SHA, informes, RAM de prueba y scripts. No
incluye ISO ni discos. Los scripts requieren el proyecto e imagenes
fuente existentes y sus bibliotecas/emuladores. Se exigen los SHA exactos:
no es un instalador universal para otras builds. Las posiciones son RVA,
con offsets de archivo fuente y VA preferida. Las notas previas describen
las etapas anteriores. Para volver, usar 86box-v18.cfg y su disco v18 con
el emulador detenido. Los PC de excepcion pueden apuntar a trampolines.
'''
    en='''NT4 FOR 386 - v19 - EXCHANGEADD AND SEPARATE COMPAREEXCHANGE REVIEW
2026-12-02

Active: vm/original-386/86box.cfg -> disk-386-v19.img. Rollback: v18 disk
and 86box-v18.cfg. No new ISO. Only FAXSVC changes; 64 earlier payload
binaries remain byte-identical. The complete catalog has 830 rows.

EXCHANGEADD: FOUR INSTALLED REPLACEMENTS
Of eight current calls, FAXSVC RVAs 6B6B/6B81/9480/9491 discard the old
value. RPCSS D899/1238F, RPCRT4 10650 and SECURITY 36D8 store it and remain
unchanged. Exact IAT import, source hash, rooted code, six-byte CALL,
HIGHLOW at CALL+2 and known interior-entry checks are required.
386: POP ECX; POP EAX; LOCK ADD [ECX],EAX; JMP CALL+6. Pointer, addend,
ECX, other live registers and eight-byte stdcall cleanup match. EAX differs
from the old-value return only where proved dead. ADD/XADD defined flags
match fully, including CF; no dead-CF assumption is needed. The reference
executes the real 15-byte KERNEL32 export at RVA 5160.
486+: execute the original relocated IAT CALL and retain full native return,
flags/register/stack behavior. FAX's previous INC cache/initializer is reused
(ID/AC/CPUID, cache 0 unknown/1 386/2 native). No CLI/STI/kernel helper/#UD
is used in these four new compatible paths.

Two callers overwrite EAX themselves. The other two first call known imports:
EnterCriticalSection forwards to NTDLL!RtlEnterCriticalSection RVA 7600;
CreateFileW resolves to KERNEL32 RVA 10B9A. Actual callee code is proved to
kill incoming EAX on every path before reading it. Hashes, entrypoints and
proofs are recorded. This is not a blanket volatile-register/ABI assumption
and does not cover hooks or modified callees. The native CALL operand fixup
is relocated; all other original fixups remain. PE imports/entry/checksum/
debug data and the old 64-KiB allocation are checked. Previous FAX INC spans
are byte-identical and receive final file hashes in their sidecar metadata.

COMPAREEXCHANGE: SEPARATE REVIEW, NO NEW DIRECT FOLD
All 13 current imported CAS calls were rechecked in MQLOGMGR, WS2HELP,
RPCSS, RPCRT4, RPCLTSCM and GDI32. They condition pointer/handle/owner writes
on NULL, an expected entry or a -1 sentinel. Discarding old EAX does not
remove the conditional-write predicate. WS2HELP 1F77/1FEC increments only
while nonnegative; a writer can install a negative sentinel between the
read and operation. Blind LOCK INC modifies it instead of retrying the
guard. RPCRT4 2FAD9 must retry node.next together with head publication:
XCHG with stale next can lose a node, while fixing next after publication
exposes an incompletely linked node. Split CMP/JNE/MOV is not atomic if
another writer intervenes. Bit primitives do not provide full-DWORD CAS.
The existing 386 user exception compatibility and native 486+ CMPXCHG remain.
No Ring-3 CLI/STI, non-atomic generic CAS or new locking protocol is installed.
Kernel/KERNEL32 are unchanged. This does not claim coordinated CAS algorithms
are impossible; it rejects the direct folds for these observed protocols.
Dynamic resolution and arbitrary writers are outside exhaustive coverage.

FRESH VALIDATION
ADD: 6,144 semantic + 52 selector + 192 protection cases = 6,388. Previous
FAX INC: 1,012 cases. Installed changes have 7,400 new cases in total.
Final emitted code executes at CPL3/IOPL0, two bases, both CPU routes,
13 selector profiles, cold/warm cache, all flags/live registers/stack/memory.
24 old values are crossed with eight addends including zero, +/-1, signed
limits, +/-7 and 87654321. Native return EAX is checked fully. Protection
tests model COW with changed values before whole-instruction restart,
two-page DWORDs, denied writes and unmapped memory. Unicorn models feature
mutability/fault resolution; this is not the full Windows page-fault handler,
an SMP workload or a cycle benchmark.
CAS: 512 cases execute the original 19-byte export at RVA 514C; four unsafe
XCHG/split-store counterexamples execute machine code, two protocol examples
are state models. CLI/STI at CPL3/IOPL0 raise #GP. These are rejection/reference
checks, not an installed CAS replacement.

Invisible boots: 86Box 5.2 Am386DX40/387/32 MiB on a private desktop never
activated, 180 seconds with 90 seconds observing initialized logon; QEMU TCG
486 with display=none/disposable snapshots, 240 seconds. Both reach CSRSS,
Winlogon, Services and LSASS without bugcheck. Resident kernel/GDI/CSRSRV/
INC/DEC spans are verified. FAXSVC was not observed running: boot is system
regression evidence, not a fax workload. All four new sites are covered by
the CPL3 tests, not claimed as boot-exercised. Hardware-present user pages
only are read; absent pages/modules are documented.

PACKAGE
Full payloads, 830-site catalogs, ADD/CAS decisions, flow proofs, hashes,
reports, test RAM and scripts are included, without ISO or VM disk images.
Scripts require the existing source project/images and libraries/emulators;
exact hashes are enforced, not a universal installer for other builds.
Addresses are RVAs with source file offsets/preferred VAs. Prior notes cover
earlier stages. Roll back using saved 86box-v18.cfg and its disk with the
emulator stopped. Fault PCs may lie inside emitted trampolines.
'''
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8');(DOC/'README-EN.txt').write_text(en,encoding='utf-8')
    summary={'version':'v19','installed':installed,'new_ADD_cases':nadd,'FAX_INC_regression_cases':ninc,
        'total_new_patch_cases':nadd+ninc,'CAS_reference_cases':castest['native_CAS_cases'],'CAS_counterexamples':len(castest['counterexamples']),
        'CAS_privilege_cases':len(castest['ring3_privilege_tests']),'CAS_new_replacements':0,
        'runtime':{label:json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text()) for label in ['v19-private386-final','v19-native486-final']}}
    (DOC/'release-validation.json').write_text(json.dumps(summary,indent=2)+'\n')
    files=[]
    for p in OUT.rglob('*'):
        if p.is_file() and not {'source','user-source'}.intersection(p.relative_to(OUT).parts):files.append((p,'payload/'+p.relative_to(OUT).as_posix()))
    for folder in [DOC,ROOT/'documentation/v18',ROOT/'documentation/v17',ROOT/'documentation/v16',ROOT/'documentation/v15']:
        for p in folder.iterdir():
            if p.is_file() and p.name!='SHA256SUMS.txt':files.append((p,'documentation/'+folder.name+'/'+p.name))
    for p in (ROOT/'reports').glob('kernel-386-v19-*.json'):
        if '-prepared-' not in p.name and '-progress' not in p.name:files.append((p,'reports/'+p.name))
    for label in ['v19-private386-final','v19-native486-final']:
        for name in ['result.json','static-runtime-integrity.json','guest-ram.bin']:files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
    scripts=['audit_exchangeadd_v19.py','user_exchangeadd_v19.py','test_exchangeadd_v19.py','test_prior_v19.py',
        'audit_pe_v19.py','audit_compareexchange_v19.py','test_compareexchange_v19.py','prepare_vm_v19.py','boot_private_v19.py',
        'headless_boot_v19.py','verify_runtime_v19.py','promote_vm_v19.py','document_v19.py',
        'promote_vm_v18.py','verify_runtime_v18.py','prepare_vm_v17.py','audit_increment_v17.py','user_increment_v17.py',
        'test_increment_v17.py','verify_runtime_v17.py','static_386_pe.py','static_386_plan.py','static_386_liveness.py',
        'static_386_helpers.py','audit_atomic_folds.py','user_bswap_v14.py','kernel_386_v14.py','kernel_stage1.py',
        'test_static_386_v14.py','test_cpu_family_v13.py','test_ring3_atomic_family.py','test_user_bswap_v14.py',
        'inspect_installed_boot.py','prepare_static_vm_v14.py','promote_static_v14.py','boot_86box_private_v14.py',
        'headless_boot_v14.py','probe_private_guest_v14.py','verify_runtime_v16.py','verify_static_runtime_v15.py','analyze_static_runtime_v14.py']
    files += [(ROOT/name,'scripts/'+name) for name in scripts]
    (DOC/'SHA256SUMS.txt').write_text(''.join(sha(p)+'  '+name+'\n' for p,name in files));files.append((DOC/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-v19-patch-and-documentation.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for line in z.read('SHA256SUMS.txt').decode().splitlines():
            expected,name=line.split('  ',1);assert hashlib.sha256(z.read(name)).hexdigest()==expected,name
    print(target,target.stat().st_size,sha(target),len(files),'files; CRC and SHA manifest verified')
if __name__=='__main__':main()
