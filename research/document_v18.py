"""Bilingual v18 release, DEC dispositions, all 826 sites and validated payloads."""
from pathlib import Path
import sys,json,csv,hashlib,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v18';DOC=ROOT/'documentation/v18'
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DOC.mkdir(exist_ok=True)
    installed=json.loads((ROOT/'reports/kernel-386-v18-installed.json').read_text())
    review=json.loads((ROOT/'reports/kernel-386-v18-decrement-review.json').read_text())
    dec=json.loads((ROOT/'reports/kernel-386-v18-decrement-tests.json').read_text())
    inc=json.loads((ROOT/'reports/kernel-386-v18-prior-increment-tests.json').read_text())
    bswap=json.loads((ROOT/'reports/kernel-386-v18-user-bswap-tests.json').read_text())
    fields=['semantic_cases','cpu_selector_cases','protection_cases']
    ndec=sum(dec[k] for k in fields);ninc=sum(inc[k] for k in fields);nbs=sum(x['cases'] for x in bswap)
    assert dec['passed'] and inc['passed'] and all(x['passed'] for x in bswap)
    assert (ndec,ninc,nbs)==(36348,49776,1920)
    rows=json.loads((ROOT/'documentation/v17/instruction-sites.json').read_text());new=[];metas=[]
    for path in sorted((OUT/'user').glob('*.decrement.json')):
        m=json.loads(path.read_text());p=pefile.PE(str(OUT/'user-source'/m['name']));q=pefile.PE(str(OUT/'user'/m['name']))
        assert sha(OUT/'user'/m['name'])==m['output_sha256'];metas.append(m)
        for r in rows:
            if r['module']==m['name']:r['output_sha256']=m['output_sha256']
        for guest in m['guest_paths']:
            for op in m['operations']:
                a=op['rva'];new.append({'module':m['name'],'mode':'user','guest_path':guest,'source_sha256':m['source_sha256'],
                    'output_sha256':m['output_sha256'],'original_instruction_rva':hex(a),'original_file_offset':hex(p.get_offset_from_rva(a)),
                    'original_preferred_va':hex(m['base']+a),'original_bytes':op['original_bytes'],
                    'original_instruction':'call KERNEL32!InterlockedDecrement via IAT','strategy':op['optimization'],
                    'patch_entry_rva':hex(a),'patch_entry_bytes':q.get_data(a,6).hex(),'stub_rva':hex(op['stub_rva']),
                    'native_instruction_rva':hex(op['native_rva']),'compat_lock_dec_rva':hex(op['compat_atomic_rva']),
                    'assembly':op['asm'],'liveness_proof':{'eax':op['eax_liveness_proof'],'cf':op['cf_liveness_proof']},
                    'reachability':op['reachability'],'iat_rva':hex(op['iat_rva'])})
    assert len(new)==145;rows+=new;assert len(rows)==826
    for name,data in [('instruction-sites',rows),('decrement-sites',new)]:
        (DOC/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        with (DOC/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
            cols=list(dict.fromkeys(k for r in data for k in r if k not in ['assembly','liveness_proof']))
            w=csv.DictWriter(f,cols,extrasaction='ignore');w.writeheader();w.writerows(data)
    with (DOC/'decrement-review.csv').open('w',encoding='utf-8-sig',newline='') as f:
        cols=['module','guest_path','rva_hex','accepted','reasons','reachability','source_sha256'];w=csv.DictWriter(f,cols,extrasaction='ignore');w.writeheader()
        for r in review['sites']:w.writerow(dict(r,reasons=' | '.join(r['reasons'])))
    es='''NT4 PARA 386 - v18 - INTERLOCKEDDECREMENT / LOCK DEC - 2026-12-02

ESTADO
Activa: vm/original-386/86box.cfg -> disk-386-v18.img.
Respaldo inmediato: disk-386-v17.img y 86box-v17.cfg. No se genero otra ISO.
Se examinaron 1.065 llamadas de la imagen inventariada contra los archivos
actuales v17. Se integran 145 sitios en 41 rutas, correspondientes a 39
binarios diferentes y 143 posiciones de codigo unicas: WINSPOOL.DRV y
XENROLL.DLL aparecen en dos ubicaciones cada uno. Se verificaron las copias.
Las otras 920 llamadas se conservan. Las mejoras previas INC, BSWAP, XCHG,
kernel y drivers permanecen. El catalogo completo tiene 826 filas, incluidas
las alternativas UP/MP que no se cargan simultaneamente.

CRITERIO DE ADMISION
Se lee cada binario actual v17 y se registra su SHA exacto. Se reconstruye
el flujo directo desde entrypoint, exports y punteros de codigo relocados,
decodificando destinos reales cuando el barrido lineal atraveso datos.
Se excluyen metadatos PE y los datos embebidos ya confirmados. Cada sitio
admitido es CALL [IAT] de seis bytes a KERNEL32!InterlockedDecrement, con
HIGHLOW exactamente en CALL+2 y sin entradas conocidas al interior del CALL.
Se revisan saltos/llamadas directos, exports y punteros HIGHLOW del archivo.
Desde CALL+6, EAX y CF deben sobrescribirse en TODOS los caminos antes de
leerse; no se presume que otra llamada/retorno mate un registro.

815 llamadas tienen EAX vivo o sin prueba de descarte, y 319 tienen CF vivo
o sin prueba; las categorias se solapan. Su union son las 920 conservadas.
Muchos contadores se usan para decidir si se libera un objeto, por lo que
no se reemplaza su valor devuelto con una operacion que no lo devuelve.
Los informes tambien registran entradas, relocaciones y alcance no probados.
Todos los sitios que superaron las pruebas de EAX/CF tambien superaron los
demas requisitos de esta revision. No se afirma que otras transformaciones
de bloques mayores sean imposibles. Saltos indirectos calculados y codigo
generado/modificado en ejecucion no se resuelven exhaustivamente.

CODIGO Y CPU
CALL FF 15 xx xx xx xx -> E9 rel32 y NOP. La relocacion original en CALL+2
se elimina y se crea otra en el operando de la copia nativa del CALL.
El selector guarda/restaura flags y registros durante la deteccion ID/AC,
usando CPUID solo cuando existe. Cache: 0=sin inicializar, 1=386, 2=nativo.
Cuando el modulo ya tenia selector INC/BSWAP, se reutiliza la misma cache y
el inicializador; la ruta caliente no vuelve a detectar CPU.

386: POP ECX; LOCK DEC DWORD PTR [ECX]; JMP CALL+6.
POP ECX recoge el puntero preparado por el llamador y reproduce ECX y la
limpieza stdcall de cuatro bytes del export. Se resta atomically en memoria.
El export original de esta build carga EAX=FFFFFFFF, hace XADD y DEC EAX,
y termina en RET 4. La ruta nueva no produce el EAX de salida, y su CF puede
diferir: ambos estan muertos segun las pruebas. OF/SF/ZF/AF/PF coinciden con
el DEC EAX original. No se utiliza CLI/STI, un helper de kernel ni #UD.

486 y superiores: se ejecuta el CALL IAT original trasladado, que conserva
la implementacion nativa y su resultado completo, flags, registros y pila.
No se cambia globalmente InterlockedDecrement. Las otras llamadas siguen
su ruta anterior, incluida la compatibilidad #UD de usuario cuando aplica.

PE, UBICACION Y CONSERVACION
Se preservan imports, exports, entrypoint, recursos y datos debug. Se
actualizan checksum, punteros de archivo y relocaciones de las instrucciones
trasladadas. Toda relocacion anterior que no pertenecia a un CALL sustituido
debe seguir existiendo. Las zonas de codigo INC/BSWAP anteriores se comparan
byte a byte con v17, y sus metadatos reciben el SHA final de cada archivo.
Cuando cabe, se usa relleno vacio verificado posterior al payload anterior
o al final de la seccion original; se comprueba que no hay datos, directorios,
exports, relocaciones ni punteros HIGHLOW originales dirigidos a esa zona.
Los limites del payload anterior estan vinculados a sus SHA y metadatos.
Si no cabe, se anexa antes de .reloc. Todas las imagenes finales caben dentro
de su reserva anterior redondeada a 64 KiB. La cache y los stubs antiguos no
se sobrescriben. Los nueve payloads nativos y CSRSRV/KERNEL32 son identicos a v17.

VALIDACION NUEVA: 88.044 CASOS
DEC: 27.456 casos de semantica, 2.028 de selector y 6.864 de proteccion;
total 36.348 sobre los 143 sitios de codigo distintos.
Regresion INC: 49.776 casos sobre los 197 sitios distintos de v17.
Regresion BSWAP: 1.920 casos sobre los 20 sitios de QUARTZ.
Se ejecutan los binarios finales en CPL3/IOPL0, dos bases de carga, 13
perfiles CPU y cache fria/caliente. Cada sitio se ejecuta en rutas 386 y
486 con valores limite/aleatorios, pila, registros y flags comparados.
La referencia DEC ejecuta el CALL y los 17 bytes reales del export en RVA
5124. La ruta nativa compara EAX y CF completos; solo la compatible aplica
el descarte probado. Se incluyen COW con valor cambiado antes del reinicio,
DWORD de dos paginas, denegacion de escritura y memoria ausente.
Unicorn modela ID/AC/CPUID y la resolucion de fallos; se reinicia toda la
instruccion RMW con su contexto/EFLAGS previo. No se ejecuta el manejador
completo de paginas de Windows en estos casos ni se mide SMP o ciclos.
Un fallo puede indicar un PC dentro del trampolin.

ARRANQUES INVISIBLES
86Box 5.2: Am386DX40, 387, 32 MiB, escritorio privado nunca activado.
QEMU TCG: CPU 486, display=none, snapshots descartables.
Ambos llegan a CSRSS, Winlogon, Services y LSASS sin BSOD. El 386 se observa
210 segundos, incluidos 90 tras iniciar el subsistema de logon; el 486,
240 segundos. Se verifican kernel/GDI y CSRSRV, con su cache 1/2 correcta.
Los seis modulos DEC observados en ambas capturas son MSVCRT, RPCRT4,
SPOOLSS, WINSPOOL, WINSRV y WLDAP32; se comparan 40/47 rangos presentes.
Se comprueban tambien los rangos INC residentes. La lectura de usuario
exige PTE hardware-present y documenta listas de carga o paginas ausentes.
Las capturas inactivas no demuestran que se ejecutaran todos los sitios.
Una cache compartida puede inicializarse mediante INC o BSWAP; no prueba
por si sola una llamada DEC. Cada sitio tiene las pruebas CPL3 anteriores.

ARCHIVOS Y REPRODUCCION
El ZIP contiene los payloads completos, catalogos CSV/JSON de los 826 sitios,
las 1.065 decisiones DEC, SHA, pruebas de liveness, informes, capturas RAM y
scripts. No contiene ISO ni discos de VM. Las notas v17/v16/v15 describen
las etapas previas. Los scripts requieren el proyecto e imagenes fuente
existentes, las bibliotecas Python y los emuladores instalados; se exigen
los SHA de entrada. No es un instalador universal para otra build de NT4.
Todas las posiciones son RVA, con offset de archivo fuente y VA preferida.
Para volver a v17, usar 86box-v17.cfg y su disco con el emulador detenido.
'''
    es=es.replace('Se resta atomically en memoria.','Se realiza la resta atomica en memoria.')
    en='''NT4 FOR 386 - v18 - INTERLOCKEDDECREMENT / LOCK DEC - 2026-12-02

Active: vm/original-386/86box.cfg -> disk-386-v18.img. Immediate rollback:
disk-386-v17.img and 86box-v17.cfg. No new ISO. Of 1,065 inventoried calls
reviewed against current v17 files, 145 path-sites are installed in 41 file
paths: 39 distinct binaries and 143 distinct code sites. WINSPOOL and XENROLL
each have two identical copies, both installed and verified. The remaining
920 calls are retained. All earlier INC/BSWAP/XCHG/native changes remain.
The complete catalog has 826 rows, including alternative UP/MP kernels.

REVIEW AND EQUIVALENCE
Sources are hashed from v17. A full-image rooted direct CFG starts at entry,
exports and relocated code pointers, excluding metadata/confirmed embedded
data and decoding actual branch targets where linear alignment was lost.
Each admitted site is an exact six-byte KERNEL32!InterlockedDecrement IAT
CALL with HIGHLOW at CALL+2 and no known interior direct/export/pointer entry.
EAX and CF must be overwritten on every continuation path before a read,
without assuming calls/returns kill registers. 815 calls fail the EAX proof,
319 fail CF; categories overlap and their union is the 920 retained calls.
Object-release code commonly consumes the return value. All sites passing
these two proofs also pass the remaining checks. Larger-block transforms
are not proved impossible; computed indirect/generated flow is not exhaustive.

CALL becomes E9 rel32 plus NOP. Its HIGHLOW is moved to the native CALL copy.
The cached ID/AC/CPUID selector preserves caller state; CPUID is used only if
supported. Cache 0=unknown, 1=386, 2=native. Existing INC/BSWAP caches and
initializers are shared where available; warm paths do not repeat detection.
386: POP ECX; LOCK DEC [ECX]; JMP CALL+6. This preserves the actual pointer
register and four-byte stdcall cleanup. The original export loads EAX=-1,
XADDs, DECs EAX and RETs 4. New EAX/CF differences are allowed only by the
dead-output proofs; other arithmetic flags match. No CLI/STI/kernel helper/#UD.
486+: the original relocated IAT CALL invokes the native export, retaining
full return, register, flag and stack semantics. The global Decrement export
and the other 920 callers are not converted; user #UD remains for other sites.

PE AND PLACEMENT
Imports/exports/entry/resources/debug data are preserved; checksum, file
pointers and fixups are updated. All original nonselected HIGHLOW fixups must
remain. Old INC/BSWAP code spans are byte-checked against v17, and prior
sidecars receive final file hashes. Verified empty tail padding is used when
it fits, with no original directory/export/HIGHLOW/data-pointer reference;
previous payload boundaries are tied to their source hashes and metadata.
Otherwise code is appended before relocations. Every final image fits its
previous allocation rounded to 64 KiB. No old cache/stub is overwritten.
All nine native payloads and CSRSRV/KERNEL32 are byte-identical to v17.

88,044 FRESH CASES
DEC: 27,456 semantic + 2,028 selector + 6,864 protection = 36,348 cases
covering all 143 distinct emitted sites. Prior INC: 49,776 cases on all 197
sites. QUARTZ BSWAP: 1,920 cases on its 20 sites. Final DLL code executes at
CPL3/IOPL0, two load bases, 13 CPU profiles, cold/warm cache, boundary/random
values, memory/register/stack/flag comparisons. Native routes compare full
EAX/CF; only 386 applies the proved dead-state mask. DEC reference calls the
actual 17-byte KERNEL32 export at RVA 5124. Protection cases cover COW with
value changes before complete RMW restart, crossing DWORDs, denied writes
and unmapped memory. Unicorn models CPU feature mutability and fault/COW
resolution, restoring pre-instruction context/EFLAGS. This is not a full
Windows page-fault handler, SMP test or cycle benchmark. Fault PCs may lie
inside emitted trampolines.

INVISIBLE BOOTS
86Box 5.2 Am386DX40/387/32 MiB uses a private desktop never activated; QEMU
TCG 486 uses display=none/disposable snapshots. Both reach CSRSS, Winlogon,
Services and LSASS without bugcheck. The 386 runs 210 seconds, including 90
seconds observing the initialized logon subsystem; 486 runs 240 seconds.
Kernel/GDI/CSRSRV spans and CSRSRV CPU caches 1/2 match. Six DEC modules are
observed in both captures (MSVCRT, RPCRT4, SPOOLSS, WINSPOOL, WINSRV, WLDAP32),
with 40/47 hardware-present ranges checked. Resident INC ranges are also
verified. Unavailable user loader pages are documented, not interpreted as
physical RAM. Idle captures do not prove execution of every site; a shared
cache might be initialized by INC/BSWAP rather than DEC. All sites have the
separate CPL3 execution tests above.

PACKAGE AND REPRODUCTION
Full payloads, the 826-site catalog, all 1,065 DEC dispositions, liveness
proofs, hashes, reports, test RAM and scripts are included, without ISO/VM
disk images. Prior release notes describe earlier stages. Scripts require
the existing source project/images, installed Python libraries/emulators
and exact input hashes; this is not a universal installer for other NT4
builds. Locations are RVAs with source file offsets/preferred VAs. Use saved
86box-v17.cfg and its disk with the emulator stopped to roll back.
'''
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8');(DOC/'README-EN.txt').write_text(en,encoding='utf-8')
    summary={'version':'v18','installed':installed,'new_DEC_cases':ndec,'prior_INC_cases':ninc,'BSWAP_cases':nbs,
        'total_fresh_cases':ndec+ninc+nbs,'reviewed_calls':1065,'admitted_path_sites':145,'retained_original_calls':920,
        'runtime':{label:json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text()) for label in ['v18-private386-final','v18-native486-final']}}
    (DOC/'release-validation.json').write_text(json.dumps(summary,indent=2)+'\n')
    files=[]
    for p in OUT.rglob('*'):
        if p.is_file() and not {'source','user-source'}.intersection(p.relative_to(OUT).parts):files.append((p,'payload/'+p.relative_to(OUT).as_posix()))
    for folder in [DOC,ROOT/'documentation/v17',ROOT/'documentation/v16',ROOT/'documentation/v15']:
        for p in folder.iterdir():
            if p.is_file() and p.name!='SHA256SUMS.txt':files.append((p,'documentation/'+folder.name+'/'+p.name))
    for p in (ROOT/'reports').glob('kernel-386-v18-*.json'):
        if '-prepared-' not in p.name and '-progress' not in p.name:files.append((p,'reports/'+p.name))
    for label in ['v18-private386-final','v18-native486-final']:
        for name in ['result.json','static-runtime-integrity.json','guest-ram.bin']:files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
    scripts=['audit_decrement_v18.py','user_decrement_v18.py','audit_pe_v18.py','test_decrement_v18.py','test_prior_v18.py',
        'prepare_vm_v18.py','boot_private_v18.py','headless_boot_v18.py','verify_runtime_v18.py','promote_vm_v18.py','document_v18.py',
        'audit_increment_v17.py','user_increment_v17.py','test_increment_v17.py','prepare_vm_v17.py','verify_runtime_v17.py',
        'static_386_pe.py','static_386_plan.py','static_386_liveness.py','static_386_helpers.py','audit_atomic_folds.py',
        'user_bswap_v14.py','kernel_386_v14.py','kernel_stage1.py','test_static_386_v14.py','test_cpu_family_v13.py',
        'test_ring3_atomic_family.py','test_user_bswap_v14.py','inspect_installed_boot.py','prepare_static_vm_v14.py',
        'promote_static_v14.py','boot_86box_private_v14.py','headless_boot_v14.py','probe_private_guest_v14.py',
        'verify_runtime_v16.py','verify_static_runtime_v15.py','analyze_static_runtime_v14.py']
    files += [(ROOT/name,'scripts/'+name) for name in scripts]
    (DOC/'SHA256SUMS.txt').write_text(''.join(sha(p)+'  '+name+'\n' for p,name in files));files.append((DOC/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-v18-patch-and-documentation.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for line in z.read('SHA256SUMS.txt').decode().splitlines():
            expected,name=line.split('  ',1);assert hashlib.sha256(z.read(name)).hexdigest()==expected,name
    print(target,target.stat().st_size,sha(target),len(files),'files; CRC and SHA manifest verified')
if __name__=='__main__':main()
