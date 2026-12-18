"""Create a bilingual v14 addendum, exact site catalog and local patch archive."""
from pathlib import Path
import json,csv,hashlib,collections,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v14';DOC=ROOT/'documentation/v14'

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DOC.mkdir(parents=True,exist_ok=True)
    installed=json.loads((ROOT/'reports/kernel-386-v14-installed.json').read_text())
    modules=[json.loads(p.read_text()) for p in sorted(OUT.glob('*.static.json'))]
    users=[json.loads(p.read_text()) for p in sorted((OUT/'user').glob('*.user.json'))]
    rows=[];layouts=[]
    import sys
    sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
    import pefile
    for m in modules+users:
        user=m.get('mode')=='user';payload=OUT/('user' if user else '')/m['name']
        source=OUT/('user-source' if user else 'source')/m['name'];p=pefile.PE(data=source.read_bytes())
        q=pefile.PE(data=payload.read_bytes());assert sha(payload)==m['output_sha256']
        operations={x['rva']:x for x in m['operations']};direct={x['rva']:x for x in m.get('direct_optimizations',[])}
        items=m.get('items') or [{'rva':x['rva'],'op':'bswap','bytes':p.get_data(x['rva'],2).hex(),'asm':'bswap '+x['reg']} for x in m['operations']]
        for item in items:
            at=item['rva'];d=direct.get(at);op=operations.get(at);window=next((w for w in m['windows'] if w['start']<=at<w['end']),None)
            row={'module':m['name'],'mode':'user' if user else 'kernel','guest_path':m['guest_path'],
                 'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
                 'original_rva':hex(at),'original_preferred_va':hex(m['base']+at),
                 'original_file_offset':hex(p.get_offset_from_rva(at)),
                 'operation':item['op'],'original_instruction':item['asm'],'original_bytes':item['bytes'],
                 'strategy':'direct LOCK ADD' if d else 'CPU-selected static trampoline',
                 'patch_start_rva':hex(at if d else window['start']),
                 'patched_bytes':d['new_bytes'] if d else q.get_data(window['start'],window['end']-window['start']).hex(),
                 'stub_rva':hex(op['stub_rva']) if op else '',
                 'native_instruction_rva':hex(op['native_rva']) if op else '',
                 'window_end_rva':hex(window['end']) if window else '',
                 'source_result_dead_proof':bool(d),'stub_assembly':op['asm'] if op else '',
                 'dead_suffix_instructions':d['removed_dead_instructions'] if d else [],
                 'liveness_proof':d['proof'] if d else None}
            rows.append(row)
        layouts.append({k:m.get(k) for k in ['name','mode','guest_path','base','source_sha256','output_sha256','source_size','output_size','helpers','user_only_ud_gate_rva','cache_rva','initializer_rva','old_relocations','new_relocations','lock_prefix_table']})
    assert len(rows)==477 and sum(x['strategy']=='direct LOCK ADD' for x in rows)==142
    (DOC/'instruction-sites.json').write_text(json.dumps(rows,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    fields=[k for k in rows[0] if k not in ['stub_assembly','dead_suffix_instructions','liveness_proof']]
    with (DOC/'instruction-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader();writer.writerows(rows)
    (DOC/'binary-layouts.json').write_text(json.dumps(layouts,indent=2)+'\n')
    counts='\n'.join(f"  {m['name']}: {len(m.get('items',m['operations']))} sitios/sites; {len(m.get('direct_optimizations',[]))} LOCK ADD" for m in modules+users)
    hashes='\n'.join(f"  {m['output_sha256']}  {m['name']}" for m in modules+users)
    es='''PARCHE NT4 PARA 386 — v14 — 2026-12-02

Estado y uso
La configuración activa está en vm/original-386/86box.cfg y selecciona
disk-386-v14.img. Se conserva disk-386-v13.img junto a 86box-v13.cfg como
respaldo. Ambos discos tienen 504 MiB; el auxiliar C: sigue separado.
No se generó otra ISO: esta revisión modifica los binarios y el sistema
instalado. Las ISO y extracciones originales se habían eliminado previamente.
El cartel de arranque observado identifica NT 4.0 build 1381, Service Pack 6;
la identidad exacta de esta revisión se establece con hashes, sin certificar
que corresponda a una ISO comercial SP6a.

La historia del instalador, GRUB, CPU check, pantalla corrupta, Interlocked,
CSRSRV, COW y las ISO anteriores continúa en ../PARCHE-NT4-386-ES.html y su
catálogo. Aquella captura de Propiedades del sistema pertenece a v12.
Este documento registra las modificaciones posteriores v13/v14 y su prueba.

Selección de procesador
v13 añadió guardas independientes para las dos entradas de compatibilidad:
#UD y el envoltorio de MmAccessFault. Para admitir el fallback se exige que
NT identifique familia 3 y que la detección real concuerde. CPUID sólo se
ejecuta si se puede modificar EFLAGS.ID; se comprueban hojas 0/1 y familia
extendida. Sin CPUID, la mutabilidad de AC distingue un 486 de un 386.
Familias 4 o superiores y resultados desconocidos conservan las rutas nativas.
v14 reutiliza esa detección y exige un solo procesador para las alternativas.

Se sustituyeron estáticamente 457 sitios del kernel/controladores: 304 XADD,
113 CMPXCHG, 24 INVLPG y 16 BSWAP. El total incluye los dos kernels alternativos
UP/MP, que no se cargan simultáneamente. Se instalaron el UP y los controladores;
el MP se entrega como binario adicional y se verificó bajo la restricción UP.
Hay 142 LOCK ADD directos y 315 operaciones en trampolines. Las 16 BSWAP de
modo kernel son 3 en WIN32K y 13 en VGA; el inventario de 76 imágenes nativas
no encontró otras BSWAP reales. Se revisaron 714 PE instalados para formar ese
inventario por extensión y dependencias de kernel, HAL y otros .SYS.

Cómo funciona cada reemplazo
Cuando el valor anterior devuelto por XADD se sobrescribe antes de leerse en
todas las rutas, se emite LOCK ADD y se rellena el espacio restante con NOP.
El análisis considera AL/AH/AX y todos los alias, ramificaciones, ciclos y
límites de llamadas. Un INC/DEC posterior sólo se elimina si tanto el resultado
como sus cinco flags modificados están muertos en todas las rutas. Las pruebas
de cada optimización incluyen el sufijo completo hasta las sobrescrituras.
LOCK ADD es una instrucción nativa válida tanto en 386 como en 486: estos 142
sitios equivalentes no necesitan selector ni emulación por excepción.

En los demás sitios se coloca E9 hacia espacio ejecutable añadido antes de
.reloc, dentro de la sección extendida .386fix. Se trasladan instrucciones
completas, se recalculan saltos relativos y se transfieren relocaciones HIGHLOW.
Se protegen destinos conocidos de saltos/llamadas, exports y punteros de código.
Las hojas INVLPG demasiado cortas usan EB hacia una isla E9; el prólogo vecino
que proporciona esa isla también se traslada conservando su comportamiento.

El trampoline conserva registros y flags. En 486+ ejecuta la instrucción
original. En 386 BSWAP usa XCHG AL,AH / ROL EAX,16 / XCHG AL,AH sobre una copia
guardada del registro; XADD/CMPXCHG usan operaciones 386 con interrupciones
enmascaradas durante el compromiso UP; INVLPG recarga CR3 y vacía el TLB.
No se declara soporte SMP ni se emulan instrucciones MMX/Pentium adicionales.

Memoria y excepciones
I386StaticCpuCompatible e I386StaticPrepareWrite se exportan desde el kernel.
Los controladores ordinarios importan esas rutinas. VGA mantiene sus imports
originales: deriva la base de WIN32K mediante su EngAllocMem ya enlazado y usa
los IAT auxiliares de WIN32K. El cargador gráfico privado de NT4 rechazaba el
descriptor ntoskrnl nuevo de la primera versión de VGA con C0000143.

PrepareWrite valida PDE/PTE, derechos de supervisor/usuario, límite de usuario,
las dos páginas de un operando cruzado y RAM física inferior a 32 MiB. Rechaza
MMIO A0000..FFFFF, rangos inválidos y páginas grandes en la ruta 386. Una página
RW residente se usa directamente. Las ausentes pasan por el #PF normal de NT;
COW/RO se resuelve mediante una llamada normal al MmAccessFault nativo, con
Write=1 y KernelMode, sin escribir PTE ni retornar mediante IRET. Se mantienen
los límites de reintento y la propagación de errores de NT. La paginación sólo
se permite si el llamador tenía IF=1; una llamada con IF=0 necesita el operando
ya residente y escribible. El antiguo COW preventivo de v12/v13 se conserva
únicamente para el 386. Un 486 evita esas alternativas de memoria.

La nueva puerta #UD envía las excepciones de kernel al tratamiento original
de NT. La compatibilidad #UD de NTDLL, KERNEL32 Interlocked y CSRSRV permanece
para modo usuario. Esto elimina la emulación #UD de las instrucciones de los
binarios nativos cubiertos; los fallos de página normales del sistema siguen
siendo necesarios y conservan el administrador de memoria de NT.

Modo usuario y datos que no son instrucciones
Se reemplazaron 20 BSWAP verificadas en QUARTZ.DLL. Cada imagen guarda una
decisión de CPU en un byte: desconocida / 386 / nativa. La inicialización usa
ID/AC/CPUID sin instrucciones privilegiadas, y la ruta caliente no repite CPUID.
Se preservan flags y registros en CPL3. No se midió la frecuencia de ejecución.
18 sitios están en rutinas MMX con su selección de CPU original; sustituir
BSWAP allí no permite ejecutar MMX en un 386. Otros candidatos ambiguos de
MSVBVM50, WOW32 y NTVDM permanecen sin modificar y conservan #UD de usuario.

El primer barrido clasificó erróneamente como BSWAP tres pares de bytes de
la tabla de exportaciones de WLDAP32, dentro de .text: RVAs 1C382, 1C3C2 y
1C406. Alterarlos provocaba C000021A al iniciar Winlogon. También se retiró
un falso positivo en ASYCFILT RVA 2D04: pertenece a una tabla de 256 bytes
leída por MOVZX en EAEC..EB1B. Ahora se excluyen directorios PE, thunks,
nombres de import y datos de depuración; esa tabla se excluye con hash y
referencias exactas. WLDAP32 y ASYCFILT finales coinciden byte a byte con v13.
La restauración reduce también sus cadenas FAT y libera los clusters extra,
evitando que Autochk amplíe de nuevo el tamaño del archivo al relleno.

Validación y límites
7312 casos semánticos de sitios estáticos; 568 sufijos LOCK ADD y 12 pruebas
de análisis; 192 casos de preparación de memoria; 1188 regresiones de usuario,
COW y puerta #UD; 1920 casos BSWAP de QUARTZ en CPL3. Total: 11192 casos.
Los cuatro falsos BSWAP y los 477 sitios admitidos tienen comprobaciones
adicionales de separación de metadatos. La prueba de memoria modela #PF;
no sustituye la prueba de arranque con paginación real.

Se arrancó invisiblemente un Am386DX40 + 387 + 32 MiB en 86Box 5.2 y un 486
con 32 MiB en QEMU TCG. Winlogon, CSRSS, servicios y LSASS estuvieron activos
sin BSOD. En el 386 se observaron al menos 90 segundos adicionales de estabilidad.
La RAM confirma familia 3/4 y coincide en 399 rangos residentes del kernel,
WIN32K y VGA por captura; cinco rangos INIT descartables se excluyen tras el
arranque, porque sus páginas pueden reutilizarse. Las pruebas 86Box leyeron la
RAM de una copia en un escritorio privado que nunca se activó; no abrieron
ventanas visibles ni utilizaron entrada de GUI o capturas del anfitrión.
QEMU utilizó display=none y discos con snapshot descartable.

No se introdujo contraseña ni se automatizó el inicio de sesión. Esta evidencia
prueba el subsistema de inicio y las instrucciones, no una sesión de trabajo
interactiva completa, todos los caminos de cada controlador o hardware físico.
La configuración admitida sigue siendo un solo CPU y 32 MiB; cambiar RAM,
agregar controladores o usar otra build exige revisar direcciones y validaciones.
No hay un benchmark que cuantifique la mejora de rendimiento.

Catálogo y reproducción
instruction-sites.csv da módulo, RVA, VA preferida, offset físico original,
bytes originales/parcheados y destinos. instruction-sites.json añade ensamblador
y pruebas de vida. Los *.static.json de cada binario contienen ventanas completas,
instrucciones trasladadas, islas, imports y relocaciones; *.manifest.json preserva
los mapas anteriores y la puerta #UD. binary-layouts.json resume los diseños.
Los hashes siguientes identifican los binarios entregados.

Orden de construcción local: static_386_plan.py --cached; kernel_386_v14.py;
plan_user_bswap_v14.py --cached; user_bswap_v14.py. Los scripts operan con los
baseline retenidos en kernel-386-v13 y los source de v14. Python usa pefile
2024.8.26, Capstone 5.0.7, Keystone 0.9.2 y Unicorn 2.1.4 de tools/python y
../xp486-cpuid/tools/python. El inventario FAT completo necesita el disco v13,
que no está incluido en el ZIP. prepare_static_vm_v14.py crea copias aisladas;
promote_static_v14.py es una promoción única con verificaciones y respaldo.
Los programas de prueba no deben apuntarse ciegamente a una VM en uso.

SITIOS POR BINARIO
'''+counts+'\n\nSHA-256 DE SALIDA\n'+hashes+'\n'
    en='''NT4 386 PATCH — v14 — 2026-12-02

Status and use
vm/original-386/86box.cfg now selects disk-386-v14.img. The original
disk-386-v13.img and 86box-v13.cfg are retained for rollback. The system disk
is 504 MiB and the auxiliary C: boot disk remains separate. No new ISO was
created: v14 updates binaries and the installed VM. Original ISO extractions
and old ISO files had already been removed. The observed boot banner is NT4
build 1381, Service Pack 6. Exact source/output hashes identify this patch;
this work does not certify the provenance of a commercial SP6a ISO.

The installer, GRUB, CPU check, corrupt display, Interlocked, CSRSRV, COW and
earlier ISO history remains in ../NT4-386-PATCH-EN.html and its catalogs.
Its System Properties screenshot is historical v12 evidence. This addendum
records the subsequent v13/v14 implementation and boot validation.

Processor selection
v13 guards both compatibility entries: #UD and the MmAccessFault wrapper.
Compatibility requires NT family 3 and an independent hardware-family check.
CPUID is issued only when EFLAGS.ID is mutable, with leaf 0/1 and extended-family
checks. Without CPUID, mutable AC identifies an early 486 and selects native.
Family 4+, unknown CPUID results and unsupported profiles bypass compatibility.
v14 reuses this detector and restricts software atomics to one processor.

The native inventory covers 76 kernel/driver PE files, identified among 714
installed PE files through .SYS extensions and kernel/HAL/native dependencies.
457 sites are statically patched: 304 XADD, 113 CMPXCHG, 24 INVLPG and 16 BSWAP.
These totals include both alternative UP/MP kernels, never loaded together.
The UP kernel and drivers are installed; MP is supplied and semantically tested
under the same one-CPU restriction. There are 142 direct LOCK ADD replacements
and 315 CPU-selected operation stubs. All 16 kernel BSWAP sites are in WIN32K
(3) and VGA (13); the inventory found no other real native BSWAP sites.

Static replacements
XADD becomes LOCK ADD when every path overwrites its returned source register
before reading any full or partial alias. The proof handles branches, cycles
and call boundaries conservatively. A following INC/DEC is removed only if its
result and all five changed flags are also dead on every path. Each optimization
has a complete-suffix execution check. LOCK ADD is native on both CPU families;
these equivalent operations require no family dispatch or exception emulation.

Other sites receive E9 detours to executable payload space appended before
.reloc in the extended .386fix section. Complete instructions are relocated;
relative branches are reassembled and HIGHLOW operands are transferred.
Known branch/call targets, exports and relocated code pointers are protected.
Short INVLPG leaves use EB to an E9 island supplied by a relocated neighboring
prologue. Each manifest records that auxiliary detour and the unchanged return.

The stubs preserve GPRs and flags. A 486+ executes the original instruction.
A 386 reverses bytes with XCHG/ROL/XCHG in saved register state, implements
XADD/CMPXCHG with 386 arithmetic and UP interrupt exclusion, and substitutes
a CR3 reload for INVLPG. This is not SMP support or MMX/Pentium emulation.

Memory and exception behavior
The kernel exports I386StaticCpuCompatible and I386StaticPrepareWrite.
Ordinary patched drivers import them. VGA keeps its original imports: its
already-bound WIN32K EngAllocMem pointer identifies the WIN32K base, then
WIN32K's bound helper IAT supplies the kernel routines. NT4's private graphics
loader rejected the initial extra VGA ntoskrnl descriptor with C0000143.

PrepareWrite validates PDE/PTE rights, user bounds, both pages of crossing
operands and physical RAM below 32 MiB, excluding A0000..FFFFF MMIO. The 386
path rejects large pages. Resident writable RAM is a fast path. Normal NT #PF
pages in absent memory; a normal MmAccessFault(Write=1, KernelMode) call resolves
COW/RO mappings. The helper writes no PTE and performs no synthetic exception
return or IRET. It bounds retries and propagates native failures. Faultable
access requires the caller's original IF=1; IF=0 requires resident writable
memory. The v12/v13 eager COW wrapper remains gated to the 386. A 486 bypasses
the software operations and these special memory alternatives.

The new #UD gate directs kernel exceptions to original NT handling. Retained
NTDLL, KERNEL32 Interlocked and CSRSRV #UD compatibility is user-only. Covered
native instructions no longer depend on kernel #UD emulation. Ordinary page
faults remain part of the normal NT memory manager.

User mode and code/data discrimination
20 verified QUARTZ.DLL BSWAP sites have direct trampolines with a per-image
one-byte CPU cache: unknown, 386, native. Cold ID/AC/CPUID detection is entirely
unprivileged; warm calls do not repeat CPUID. CPL3 tests verify flags, GPRs and
both CPU routes. Frequency was not profiled. 18 sites are in MMX routines with
their original CPU dispatch; replacing BSWAP does not enable MMX on a 386.
Ambiguous MSVBVM50/WOW32/NTVDM candidates are retained for user #UD handling.

The first scan incorrectly treated WLDAP32 export-table bytes in .text as
BSWAP at RVAs 1C382, 1C3C2 and 1C406. Patching that data caused C000021A during
Winlogon initialization. ASYCFILT RVA 2D04 was also data: a 256-byte table read
by MOVZX at EAEC..EB1B. PE directories, import thunks/names and debug data are
now excluded; that lookup table has an exact hash/reference exclusion.
Final WLDAP32 and ASYCFILT are byte-identical to v13. Their FAT chains are also
shrunk to the restored lengths, freeing surplus clusters so Autochk does not
expand the files to their previous allocations.

Validation and limits
7312 static semantic cases; 568 complete LOCK ADD suffix cases and 12 analysis
fixtures; 192 memory preparation cases; 1188 user/COW/#UD-gate regressions;
1920 QUARTZ CPL3 cases. Total: 11192 semantic cases, plus metadata regressions
for the four false instruction pairs and exclusion checks for 477 admitted
sites. Memory tests explicitly model #PF and are complemented by real paging
in the boot checks.

Invisible boots used Am386DX40 + 387 + 32 MiB in 86Box 5.2 and a 486 with
32 MiB in QEMU TCG. CSRSS, Winlogon, services and LSASS ran without BSOD; the
386 remained observed for at least 90 seconds after the logon subsystem began.
Captured RAM confirms NT CPU families 3/4 and 399 exact resident patch ranges
in the kernel, WIN32K and VGA per capture. Five discardable INIT ranges are
excluded after boot because their physical pages can be reused. 86Box ran on
a private desktop that was never activated, with read-only guest-RAM diagnosis,
no GUI input and no host screenshots. QEMU used display=none and disposable
disk snapshots.

No password was entered or logon automated. Evidence covers the logon subsystem
and instruction semantics, not a complete interactive workload, every path in
each driver, or physical hardware. Supported configuration remains one CPU and
32 MiB. Other RAM sizes, builds and added drivers require a new audit. No
performance benchmark quantifies a speedup.

Catalog and reproduction
instruction-sites.csv records module, original RVA, preferred VA, original file
offset, bytes, patch start and destinations. instruction-sites.json adds stub
assembly and liveness proofs. Per-binary *.static.json files contain complete
windows, copied instructions, islands, imports and relocation metadata;
*.manifest.json retains earlier maps and the #UD gate. binary-layouts.json
summarizes layouts. Output hashes below identify the delivered files.

Local build order: static_386_plan.py --cached; kernel_386_v14.py;
plan_user_bswap_v14.py --cached; user_bswap_v14.py. Inputs are the retained v13
baselines and v14 source files. Python dependencies used here are pefile
2024.8.26, Capstone 5.0.7, Keystone 0.9.2 and Unicorn 2.1.4 in tools/python and
../xp486-cpuid/tools/python. Full FAT inventory additionally needs the retained
v13 disk, which is excluded from the ZIP. prepare_static_vm_v14.py creates
isolated test copies; promote_static_v14.py performs a one-time checked promotion
with rollback. Test mutators must not be pointed blindly at a running VM.

SITES BY BINARY
'''+counts+'\n\nOUTPUT SHA-256\n'+hashes+'\n'
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8')
    (DOC/'README-EN.txt').write_text(en,encoding='utf-8')
    report={'static_sites':457,'user_bswap_sites':20,'direct_lock_add_sites':142,'semantic_cases':11192,
            'metadata_regressions_passed':True,'installed':installed}
    (DOC/'release-validation.json').write_text(json.dumps(report,indent=2)+'\n')
    checks=[]
    for m in modules+users:
        rel=Path('kernel-386-v14')/('user' if m.get('mode')=='user' else '')/m['name']
        checks.append(m['output_sha256']+'  '+rel.as_posix())
    (DOC/'SHA256SUMS.txt').write_text('\n'.join(checks)+'\n')
    # All current payloads, exact baselines, scripts and small reports; no HDD,
    # ISO, emulator executable or RAM dumps. Retired bad DLLs are not included.
    files=set(p for p in (ROOT/'documentation').rglob('*') if p.is_file())
    files.update(p for p in OUT.rglob('*') if p.is_file() and 'diagnostics' not in p.parts)
    files.update(p for p in (ROOT/'kernel-386-v13').glob('*') if p.is_file())
    scripts=['kernel_386_v13.py','test_cpu_family_v13.py','kernel_386_v14.py','kernel_stage1.py',
             'static_386_plan.py','static_386_liveness.py','static_386_pe.py','static_386_helpers.py',
             'plan_user_bswap_v14.py','user_bswap_v14.py','inspect_installed_boot.py','audit_native_coverage_v14.py',
             'prepare_static_vm_v14.py','update_static_test_v14.py','promote_static_v14.py',
             'test_static_386_v14.py','test_lock_add_v14.py','test_static_memory_v14.py',
             'test_user_regressions_v14.py','test_interlocked_v12.py','test_cow_v12.py',
             'test_user_bswap_v14.py','test_pe_metadata_v14.py','headless_boot_v14.py',
             'boot_86box_private_v14.py','analyze_static_runtime_v14.py','verify_static_runtime_v14.py',
             'document_static_v14.py','probe_private_guest_v14.py','requirements-v14.txt']
    files.update(ROOT/n for n in scripts)
    files.update(p for p in (ROOT/'reports').glob('kernel-386-v14*.json') if p.is_file())
    for label in ['v14-private386-fat-final','v14-private386-final','v14-native486-final']:
        files.update(p for p in (ROOT/'reports'/label).glob('*.json') if p.is_file())
    archive=ROOT/'NT4-386-v14-patch-and-documentation.zip'
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=7) as z:
        for p in sorted(files):
            assert p.is_file(),p
            z.write(p,p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(archive) as z:assert z.testzip() is None
    print('Catalog',len(rows),'sites; archive',archive.stat().st_size,'bytes;',len(files),'files',flush=True)
    print('Archive SHA256',sha(archive),flush=True)
if __name__=='__main__':main()
