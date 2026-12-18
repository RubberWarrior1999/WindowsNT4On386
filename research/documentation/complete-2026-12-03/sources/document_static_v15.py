"""Bilingual v15 release notes, full location catalog and self-contained payload ZIP."""
from pathlib import Path
import json,csv,hashlib,sys,zipfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15';DOC=ROOT/'documentation/v15'
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DOC.mkdir(exist_ok=True);installed=json.loads((ROOT/'reports/kernel-386-v15-installed.json').read_text())
    tests=json.loads((ROOT/'reports/kernel-386-v15-static-tests.json').read_text());paging=json.loads((ROOT/'reports/kernel-386-v15-xchg-paging-tests.json').read_text())
    memory=json.loads((ROOT/'reports/kernel-386-v15-static-memory-tests.json').read_text());user=json.loads((ROOT/'reports/kernel-386-v15-user-regressions.json').read_text())
    total=sum(tests[k] for k in ['generic_cases','complete_exchange_loop_cases','afd_full_function_cases','afd_paging_and_mutation_cases'])+sum(x['cases'] for x in paging+memory)+sum(user[k] for k in ['user_interlocked_cases','global_cow_cases','user_only_ud_gate_cases'])
    assert total==23168
    modules=[json.loads(p.read_text()) for p in sorted(OUT.glob('*.static.json'))]
    users=[json.loads(p.read_text()) for p in sorted((OUT/'user').glob('*.user.json'))];rows=[]
    for m in modules+users:
        isuser=m.get('mode')=='user';src=ROOT/'kernel-386-v14/user-source'/m['name'] if isuser else OUT/'source'/m['name'];p=pefile.PE(data=src.read_bytes())
        binary=OUT/('user' if isuser else '')/m['name'];q=pefile.PE(data=binary.read_bytes());assert sha(binary)==m['output_sha256']
        operations={x['rva']:x for x in m['operations']};direct={x['rva']:x for x in m.get('direct_optimizations',[])}
        items=m.get('items') or [{'rva':x['rva'],'op':'bswap','bytes':p.get_data(x['rva'],2).hex(),'asm':'bswap '+x['reg']} for x in m['operations']]
        for item in items:
            op=operations.get(item['rva']);d=direct.get(item['rva']);w=next((w for w in m['windows'] if item['rva'] in w['items']),None)
            kind=op.get('optimization','cpu_selected_static_operation') if op else 'direct_lock_add'
            at=item['rva'] if d else w['start']
            rows.append({'module':m['name'],'mode':'user' if isuser else 'kernel','guest_path':m['guest_path'],
                'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
                'original_instruction_rva':hex(item['rva']),'original_file_offset':hex(p.get_offset_from_rva(item['rva'])),
                'original_preferred_va':hex(m['base']+item['rva']),'original_bytes':item['bytes'],'original_instruction':item['asm'],
                'strategy':kind,'patch_entry_rva':hex(at),'patch_entry_bytes':d['new_bytes'] if d else q.get_data(at,w['end']-at).hex(),
                'stub_rva':hex(op['stub_rva']) if op else '', 'native_instruction_rva':hex(op['native_rva']) if op else '',
                'compat_xchg_rva':hex(op['compat_xchg_rva']) if op and 'compat_xchg_rva' in op else '',
                'compat_lock_inc_rva':hex(op['compat_lock_inc_rva']) if op and 'compat_lock_inc_rva' in op else '',
                'assembly':op['asm'] if op else '', 'liveness_proof':d['proof'] if d else None})
    assert len(rows)==477 and sum(r['strategy']=='xchg_exchange_loop' for r in rows)==99 and sum(r['strategy']=='afd_guarded_increment' for r in rows)==1
    (DOC/'instruction-sites.json').write_text(json.dumps(rows,indent=2)+'\n')
    with (DOC/'instruction-sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=[k for k in rows[0] if k not in ['assembly','liveness_proof']];w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    hashes='\n'.join(m['output_sha256']+'  '+m['name'] for m in modules+users)
    es='''NT4 PARA 386 — v15 — AFD E INTERCAMBIOS XCHG — 2026-12-02

v15 está activa en vm/original-386/86box.cfg con disk-386-v15.img. El disco
disk-386-v14.img y 86box-v14.cfg se conservan para volver a v14. No se generó
otra ISO. Los documentos ../v14/README-ES.txt y los catálogos históricos describen
el resto del parche, instalador, detector de CPU, #UD de usuario y memoria.

Cambios instalados
Se conservan los 457 sitios nativos cubiertos, los 142 LOCK ADD y los 16 BSWAP
de modo kernel. Los 20 BSWAP de QUARTZ permanecen idénticos a v14. El total
incluye kernels UP/MP alternativos, que no se cargan simultáneamente.
Cambian cuatro binarios: NTOSKRNL.EXE, AFD.SYS, SERRDR.SYS y STREAMS.SYS.
El kernel MP, NTFS, TDI, WIN32K y VGA son byte a byte iguales a v14.

99 bucles: 76 en NTOSKRNL, 7 en SERRDR y 16 en STREAMS. El cuerpo original
CMPXCHG [ECX],EDX; JNE al mismo CMPXCHG es un intercambio incondicional.
En la ruta 386 se conservan la resolución del operando y la llamada real a
I386StaticPrepareWrite. Después se carga el valor deseado del EDX guardado,
se hace XCHG [EDI],EAX y se guarda en el EAX del contexto el valor anterior.
CMP EAX,EAX genera los flags de la comparación exitosa que termina el bucle;
se incorporan al EFLAGS guardado y el JNE trasladado sale sin repetir.
El valor intercambiado se obtiene DESPUÉS de la preparación de memoria.
El 486 ejecuta el CMPXCHG original y el JNE original trasladado: conserva
también sus reintentos si la primera comparación falla. No pasa por XCHG ni
por la preparación de memoria del 386.

AFD: función original RVA 2C0..2FD, sitio CMPXCHG RVA 2E9.
La entrada 2C0 tiene E9 y NOP hacia un selector. En 486+ se ejecutan los seis
bytes originales del prólogo y se vuelve a 2C6; el resto del cuerpo original,
incluido LOCK CMPXCHG en 2E9, no se modifica. Se comprobaron destinos externos
y punteros de código para impedir entradas que eludan este selector.

La ruta 386 conserva el prólogo y lee el contador [objeto+4] con el IF del
llamador. Si vale cero, devuelve el resultado original sin preparar escritura.
Si no es cero, reproduce los registros previos al CAS, guarda flags/registros,
aplica CLI y llama a I386StaticPrepareWrite con el EIP original 2E9. La preparación
puede resolver COW con interrupciones habilitadas según el IF original. Al volver
se RELEE el contador con IF=0: si ahora es cero, no se incrementa; si no, se hace
LOCK INC. Se reproducen EAX/ECX/EDX/EDI de la última tentativa equivalente.
POPAD/POPFD restaura el estado y el IF anterior. TEST sobre el valor anterior
reproduce los flags usados por SETG AL y el retorno original. No hay STI ciego.

El prototipo sin integración medía 46 bytes frente a 62 originales. Esa cifra
no es el tamaño del código instalado: el selector, los contextos y la preparación
de memoria se conservan. AFD crece 32 bytes respecto de v14. Los otros tres PE
modificados conservan su tamaño por la alineación del payload. No hay benchmark
de ciclos que cuantifique la mejora.

Memoria y CPU
Las rutinas exportadas de detección y preparación, sus RVAs, la puerta #UD sólo
para usuario y los exports/imports existentes son iguales a v14. Se verifican
PDE/PTE, derechos, COW, operandos de dos páginas, límites de usuario/RAM y el IF
original. El dominio sigue siendo un CPU, 32 MiB y RAM ordinaria; CLI no sustituye
LOCK frente a SMP, NMI o DMA. El 486 conserva las rutas nativas. La emulación
#UD de instrucciones permanece únicamente en modo usuario.

Pruebas nuevas sobre los PE finales: 23168 casos
  5712 casos de los demás sitios estáticos.
  12672 ejecuciones de los 99 bucles completos, no sólo del CMPXCHG aislado.
  2112 ejecuciones de la función AFD completa en dos bases y ambas CPU.
  104 casos AFD con COW, cambios del contador a cero/otro valor, cruce de página,
      IF=0, errores nativos y reintentos limitados.
  1188 casos COW de los 99 XCHG en dos bases, con dos páginas y cambio de valor.
  192 casos del preparador de memoria y 1188 regresiones de usuario/COW/#UD.
Se verifican todos los registros, flags, memoria, retorno de AFD y ejecución
de los opcodes originales en el 486. La auditoría PE comprueba checksum, imports,
exports, relocaciones y las réplicas nativas. Los 142 LOCK ADD y QUARTZ conservan
sus pruebas de vida y binarios/rutas ya verificados en v14.

Los arranques finales fueron invisibles: Am386DX40 + 387 + 32 MiB en 86Box 5.2
sobre un escritorio privado nunca activado; 486 + 32 MiB en QEMU TCG con
display=none y snapshots descartables. Ambos cargaron CSRSS, Winlogon, servicios
y LSASS sin BSOD. El 386 se observó al menos otros 90 segundos tras comenzar
ese subsistema. Las capturas de RAM verifican los 76 nuevos XCHG del kernel
residente, los bytes de sus trampolines y las conexiones de WIN32K/VGA.
No se introdujo contraseña ni se automatizó una sesión interactiva.

La lista de módulos de cada captura identifica los controladores realmente
cargados. Los controladores ausentes, incluido AFD si no hay carga de red, tienen
pruebas de PE, semántica y modelos de paginación; el arranque no equivale a un
workload real de esos controladores. Los modelos COW llaman al preparador real y
modelan MmAccessFault; no ejecutan un Windows completo dentro de Unicorn.
Un reinicio del servicio de herramientas interrumpió las primeras pruebas de
arranque; los informes final2 contienen las repeticiones completas usadas para
la promoción. No se usaron ventanas visibles, entrada de GUI ni capturas del host.

Archivos y reproducción
instruction-sites.csv da los 477 sitios nativos/usuario, offsets, RVAs, bytes y
entradas de parche. En AFD se distingue la entrada parcheada 2C0 de la instrucción
nativa preservada 2E9. instruction-sites.json añade ensamblador y pruebas de vida.
Los *.static.json contienen todas las ventanas, rutas y ubicaciones nuevas;
afd.sys.guarded-increment.asm contiene la rutina integrada completa.

python kernel_386_v15.py reconstruye desde los source/planes v14 y mapas v13.
test_static_v15.py, test_xchg_paging_v15.py, test_regressions_v15.py y audit_pe_v15.py
son las verificaciones. prepare_static_vm_v15.py trabaja sólo con copias; la
promoción se realiza una vez con promote_static_v15.py. Se requieren Python,
pefile 2024.8.26, Capstone 5.0.7, Keystone 0.9.2 y Unicorn 2.1.4. El ZIP no
incluye discos, ISO, emuladores ni volcados de RAM; las pruebas de arranque
requieren esos recursos locales. El disco v14 conservado es la fuente de rollback.

SHA-256 DE LOS BINARIOS ENTREGADOS
'''+hashes+'\n'
    en='''NT4 386 — v15 — AFD AND XCHG EXCHANGE LOOPS — 2026-12-02

The active vm/original-386/86box.cfg selects disk-386-v15.img. The exact v14 disk
and 86box-v14.cfg remain for rollback. No new ISO was generated. See the v14 and
historical documentation for the installer, CPU detector, memory and user #UD.

Four binaries change: NTOSKRNL, AFD, SERRDR and STREAMS. The MP kernel, NTFS, TDI,
WIN32K and VGA are byte-identical to v14. Coverage remains 457 native sites,
142 direct LOCK ADD, 16 kernel BSWAP and 20 unchanged QUARTZ user BSWAP sites.
Totals include alternative UP/MP kernels, never loaded together.

99 exchange loops: 76 NTOSKRNL, 7 SERRDR, 16 STREAMS. The 386 path retains operand
resolution and I386StaticPrepareWrite. It loads desired data from saved EDX,
executes XCHG [EDI],EAX, stores the previous value into saved EAX, and produces
the successful-comparison flags with CMP EAX,EAX. The relocated JNE terminates.
486+ retains the original CMPXCHG instruction and its retrying JNE, with no
386 memory preparation. This optimizes whole loops, not arbitrary isolated CAS.

AFD original function 2C0..2FD, CAS 2E9: an entry detour selects CPU mode.
486+ replays the exact six-byte prologue, then executes the untouched body from
2C6, including LOCK CMPXCHG at 2E9. External targets/code pointers were checked.
The 386 reads [object+4] with the caller's original IF. Initial zero returns
without write preparation. Nonzero reproduces pre-CAS registers, saves context,
disables IRQs and calls the original preflight with source EIP 2E9. It rereads
the count after preflight under CLI, because paging/COW may have allowed an
intervening writer. Newly zero is not incremented; otherwise LOCK INC commits.
Saved registers reproduce the final equivalent CAS attempt. POPAD/POPFD restores
the original IF; TEST old-count and SETG AL preserve return value and flags.

The standalone 46-byte prototype excluded integration overhead. The installed
AFD image grows 32 bytes over v14 after retaining selection, contexts and paging.
The three other changed PE sizes remain unchanged due to payload alignment.
No measured cycle-speedup claim is made.

CPU/paging helpers, exported RVAs, original imports/exports and user-only #UD
gate remain identical to v14. Permissions, COW, page-crossing operands, RAM/user
bounds and original IF checks remain. Scope remains one CPU and 32 MiB ordinary
RAM; CLI is not an SMP/NMI/DMA replacement for hardware locking.

23168 new checks against final PE images: 5712 general static cases; 12672 full
exchange loops; 2112 full AFD function cases; 104 AFD paging/mutation/failure
cases; 1188 XCHG COW/page-crossing cases; 192 memory-helper and 1188 user/COW/#UD
regressions. Both CPU routes and two load bases are exercised. PE audit checks
checksums, relocation uniqueness, import/export preservation and native opcodes.

Final boots were invisible: Am386DX40/387/32 MiB in 86Box 5.2 on a private desktop
that was never activated; 486/32 MiB in QEMU TCG with display=none and disposable
snapshots. Both reached CSRSS, Winlogon, services and LSASS without BSOD. The 386
was observed for at least another 90 seconds. RAM verifies 76 resident kernel
XCHG sites, detours and GDI helper bindings. No GUI input, host screenshots,
password entry or interactive logon was automated.

Capture module lists disclose which drivers loaded. Absent drivers, including
AFD when no network workload loads it, have PE/semantic/paging-model tests;
the boot is not a real workload of those drivers. Unicorn runs the real preflight
but models native MmAccessFault. A tool-service restart interrupted first boots;
the complete final2 runs are the evidence used for promotion.

instruction-sites.csv/json contain all 477 sites and exact RVAs/offsets/bytes.
AFD entry 2C0 is distinguished from preserved native opcode 2E9. Per-binary
*.static.json and afd.sys.guarded-increment.asm record complete integrated code.
Build: python kernel_386_v15.py. Tests: test_static_v15.py,
test_xchg_paging_v15.py, test_regressions_v15.py and audit_pe_v15.py. VM preparation
uses isolated copies; promotion preserves v14. Dependencies: pefile 2024.8.26,
Capstone 5.0.7, Keystone 0.9.2, Unicorn 2.1.4. The ZIP excludes HDDs, ISOs,
emulators and RAM dumps. See the Spanish notes for complete details.

OUTPUT SHA-256
'''+hashes+'\n'
    (DOC/'README-ES.txt').write_text(es,encoding='utf-8');(DOC/'README-EN.txt').write_text(en,encoding='utf-8');(DOC/'SHA256SUMS.txt').write_text(hashes+'\n')
    (DOC/'release-validation.json').write_text(json.dumps({'version':'v15','fresh_semantic_cases':total,'installed':installed},indent=2)+'\n')
    files=set(p for p in (ROOT/'documentation').rglob('*') if p.is_file())
    for folder in ['kernel-386-v13','kernel-386-v14','kernel-386-v15']:
        files.update(p for p in (ROOT/folder).rglob('*') if p.is_file() and 'diagnostics' not in p.parts)
    scripts=['kernel_386_v15.py','kernel_386_v14.py','kernel_stage1.py','static_386_pe.py','static_386_helpers.py',
      'static_386_plan.py','static_386_liveness.py','test_static_v15.py','test_static_386_v14.py','test_xchg_paging_v15.py',
      'test_regressions_v15.py','test_static_memory_v14.py','test_user_regressions_v14.py','test_interlocked_v12.py',
      'test_cow_v12.py','test_cpu_family_v13.py','audit_pe_v15.py','audit_cmpxchg_direct.py','inspect_installed_boot.py',
      'prepare_static_vm_v14.py','prepare_static_vm_v15.py','promote_static_v14.py','promote_static_v15.py',
      'headless_boot_v14.py','headless_boot_v15.py','boot_86box_private_v14.py','boot_86box_private_v15.py',
      'probe_private_guest_v14.py','analyze_static_runtime_v14.py','verify_static_runtime_v15.py','document_static_v15.py','requirements-v14.txt']
    files.update(ROOT/name for name in scripts)
    files.update(p for p in (ROOT/'reports/cmpxchg-direct-study').glob('*') if p.is_file())
    files.update(p for p in (ROOT/'reports').glob('kernel-386-v15*.json') if p.is_file())
    for label in ['v15-private386-final2','v15-native486-final2']:files.update((ROOT/'reports'/label).glob('*.json'))
    archive=ROOT/'NT4-386-v15-patch-and-documentation.zip'
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=7) as z:
        for p in sorted(files):assert p.is_file();z.write(p,p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None and not any(n.lower().endswith(('.img','.iso')) or n.endswith('guest-ram.bin') for n in z.namelist())
    print('v15 documented:',len(rows),'sites;',total,'new checks; ZIP',archive.stat().st_size,'bytes; SHA256',sha(archive),flush=True)
if __name__=='__main__':main()
