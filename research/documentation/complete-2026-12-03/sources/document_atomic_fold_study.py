"""Package read-only study results; never writes an image or installed PE."""
from pathlib import Path
import json, collections, hashlib, zipfile
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'reports/atomic-folds-study'

def main():
    s=json.loads((OUT/'summary.json').read_text())
    calls=json.loads((OUT/'import-call-sites.json').read_text())
    tests=json.loads((OUT/'user-candidate-tests.json').read_text())
    primitive=json.loads((OUT/'ring3-family-tests.json').read_text())
    qemu=json.loads((OUT/'qemu-neg-result.json').read_text())
    review=json.loads((OUT/'import-call-review.json').read_text())
    assert tests['passed'] and tests['cases']==4224 and qemu['passed']
    assert sum(x['cases'] for x in primitive['operations'] if x['passed'])==6336
    info={k:calls[k] for k in ['user_pe_files_screened','call_sites','apis','compare_exchange_calls','compare_exchange_backward_loop_candidates']}
    (OUT/'review-summary.json').write_text(json.dumps({'installed':False,'active_release':'v15 unchanged',
        'confirmed_user_prototypes':tests['sites'],'user_prototype_cases':4224,'import_scan':info,
        'import_review':review,'inventory_statuses':s['statuses'],
        'candidate_family_alternatives_not_unique_sites':s['candidate_families'],
        'primitive_cases_with_matching_results_and_defined_flags':6336,
        'unicorn_lock_neg_flag_mismatches':524,'independent_qemu_neg_case_passed':True},indent=2)+'\n')
    es='''ESTUDIO DE OPERACIONES ATOMICAS DEL 386 / NT4 - NO INTEGRADO

La version activa sigue siendo v15. Este estudio solo escribe informes y
prototipos: no modifica DLL, kernel, drivers, discos ni configuracion de la VM.

RESULTADOS CONCRETOS
1. CSRSRV.DLL: RVA 22EE, 2302, 248B, 2568 y 2835. El bloque
   F0 0F C1 01 40 (LOCK XADD [ECX],EAX; INC EAX), con EAX=1, admite
   LOCK INC DWORD PTR [ECX] porque el EAX producido y CF estan muertos
   en todos los caminos comprobados. Los otros flags aritmeticos coinciden.
2. KERNEL32!InterlockedExchange: entrada RVA 5138, CMPXCHG RVA 5143,
   reintento en NOP RVA 5142. MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX
   puede sustituir el bucle, devolviendo el valor anterior y conservando
   los registros, flags finales y RET 8 del original.
Estos seis son prototipos, no parches instalados. Antes de integrarlos hace
falta selector 386/486, revision final de entradas/relocaciones/PE, pruebas
de paginacion y COW, y arranque completo. La ruta 486+ debera seguir nativa.

FAMILIAS INVESTIGADAS
LOCK INC/DEC: incremento/decremento; preservan CF.
LOCK ADD/SUB: suma/resta; producen flags aritmeticos.
LOCK AND/OR/XOR: operacion logica; cambian flags, con AF indefinido.
LOCK NOT: invierte todos los bits; conserva los flags.
LOCK NEG: complemento a dos; cambia flags aritmeticos, CF=(valor anterior!=0).
LOCK BTS/BTR/BTC: activa/desactiva/invierte un bit y entrega su valor
  anterior en CF. ZF se conserva; OF/SF/AF/PF quedan indefinidos.
XCHG con memoria: intercambio atomico con bloqueo implicito; conserva flags.
Todas estas formas con destino en memoria existen en el 386 y pueden
ejecutarse en Ring 3 con los permisos normales de memoria. CLI/STI no
estan disponibles para implementar un CAS generico en Ring 3 con IOPL=0.

CONDICIONES PARA SUSTITUIR UN BUCLE CAS
Hay que demostrar que el bucle calcula exactamente una operacion admitida,
sin condiciones adicionales ni efectos laterales, y tratar el valor anterior,
temporales, flags, entradas interiores y direcciones. El CMPXCHG que termina
con exito deja flags de comparacion igual; una operacion RMW normalmente no.
Se deben restaurar esos flags o demostrar que no se leen. LOCK NOT no es
intercambiable sin mas con XOR -1 si se consumen flags. BTS/BTR/BTC devuelven
un bit, no el DWORD anterior. El indice de registro 47 puede acceder al
segundo DWORD: no equivale a usar bit 15 del primer DWORD tras aplicar &31.
Una operacion atomica simple no implementa por si sola un CAS generico.

ALCANCE Y LIMITES DE LA BUSQUEDA
417 sitios fuente de kernel/drivers y 638 PE de modo usuario examinados.
205 coincidencias decodificadas de modo usuario NO equivalen a 205 sitios
de codigo confirmados: algunas secciones ejecutables contienen tablas.
Se excluyen metadatos PE conocidos, pero aun hace falta revision manual.
El inventario nativo se actualizo con el analizador final. La simplificacion
simbolica de NOT/NEG se amplio durante el primer barrido de usuario y no
se volvio a aplicar a los 638 PE; KERNEL32 se reanalizo por separado.
Por ello, no se afirma ausencia global de candidatos NOT/NEG/logicos/bits.
Los 142 sitios nativos con salida XADD muerta ya usan LOCK ADD en v15.
Las alternativas INC/DEC/SUB listadas se solapan y no representan nuevos
sitios que dejen de provocar excepciones ni una mejora de velocidad medida.
Los CAS con contador enmascarado de WIN32K y los indices modulo 10 del
kernel requieren preservar su protocolo; no admiten un INC/OR ciego.
La busqueda adicional de llamadas cubre IAT directo y thunks de imports;
no sigue GetProcAddress ni todos los alias indirectos. Ver import-call-review.json.
Se hallaron 2.284 llamadas atomicas importadas, 13 a CompareExchange.
Tres bucles cercanos se revisaron: dos en WS2HELP (RVA 1F77 y 1FEC)
incrementan solo mientras el contador no es negativo; RPCRT4 (RVA 2FAD9)
enlaza un nodo antes de publicarlo. Ninguno admite INC/XCHG simple.

VALIDACION INVISIBLE
4.224 casos de los seis prototipos pasaron en CPL3/IOPL0 de Unicorn.
Se probaron valores limite/aleatorios, flags y cambios de memoria modelados
entre lectura y operacion para InterlockedExchange. No es una prueba de
paginacion real de Windows ni una prueba multiprocesador.
6.336 casos de las otras 12 primitivas pasaron valores y flags definidos.
Los 528 casos LOCK NEG producen la memoria correcta en Unicorn 2.1.4,
pero 524 discrepan en flags; el fallo se conserva en el informe, sin
convertirlo en un resultado aprobado. QEMU TCG -cpu 486, invisible y en
CPL3/IOPL0, confirmo independientemente NEG(1)=FFFFFFFF y EFLAGS=97,
igual con y sin LOCK. No se uso ni modifico la VM Windows para esa prueba.
CLI y STI generaron #GP en CPL3/IOPL0; tambien pasaron tres contraejemplos
de direccionamiento BTS/BTR/BTC con indice de registro 47.

REPRODUCIBILIDAD
Los scripts adjuntos dependen del proyecto nt4-386-audit, de sus imagenes
fuente y de las bibliotecas pefile, Capstone, Keystone y Unicorn existentes.
No se incluyen binarios de Windows ni discos. Este ZIP no es instalable.
Las direcciones son RVA, no offsets de archivo ni direcciones cargadas.
'''
    en='''386 / NT4 ATOMIC OPERATION STUDY - NOT INTEGRATED

The active release remains v15. This study changes reports and prototypes
only; installed binaries, disks and VM configuration are unchanged.

CONFIRMED PROTOTYPES
CSRSRV.DLL RVAs 22EE, 2302, 248B, 2568, 2835:
F0 0F C1 01 40 (LOCK XADD [ECX],EAX; INC EAX), with incoming EAX=1,
can use LOCK INC DWORD PTR [ECX]. The produced EAX and CF are dead on
all checked paths; other arithmetic flags match.
KERNEL32!InterlockedExchange entry RVA 5138, CMPXCHG RVA 5143, retry NOP
RVA 5142: MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX replaces the retry
loop while preserving the old-value return, registers, final flags and RET 8.
All six are prototypes. Integration still requires a 386/486 selector,
final PE/entry/relocation review, paging/COW tests and full Windows boots.
The 486+ path must retain the native implementation.

ISA AND EQUIVALENCE
The 386 supports memory LOCK INC/DEC/ADD/SUB/AND/OR/XOR/NOT/NEG and
LOCK BTS/BTR/BTC. These memory operations and implicitly locked memory
XCHG are usable at CPL3 with ordinary memory access permissions.
INC/DEC preserve CF; ADD/SUB update arithmetic flags. NOT preserves flags;
NEG updates them and sets CF iff the old operand is nonzero. Logical
operations update flags, with AF undefined. BTS/BTR/BTC return the old
bit in CF, preserve ZF and leave OF/SF/AF/PF undefined. XCHG preserves flags.
CLI/STI cannot implement a generic user CAS at ordinary Windows CPL3/IOPL0.
A successful CMPXCHG leaves equal-comparison flags; a replacement RMW must
restore them or prove them dead. Old full-word results, temporaries,
interior entries, address stability and conditional protocols also matter.
Bit index register 47 can address the next DWORD; masking it to 15 in the
first DWORD changes semantics. Bit primitives do not return the old DWORD.

COVERAGE AND LIMITATIONS
417 native source sites and 638 user PE files were screened. The 205
decoded user matches are not all confirmed executable code: executable
sections can contain data tables. Known PE metadata is excluded, but manual
review is still required. Native results were refreshed with the final
analyzer. NOT/NEG symbolic normalization was extended during the first
user scan and was not reapplied to all 638 PEs; KERNEL32 was reanalyzed
separately. This is not a proof that no other logical/unary/bit folds exist.
The 142 native dead-result XADD sites already use LOCK ADD in v15.
INC/DEC/SUB alternatives overlap; these are not additional avoided faults
or a measured performance gain. WIN32K masked counters and native modulo-10
indices cannot be replaced blindly by INC/OR. The separate import-call
scan covers direct IAT and import-thunk calls, not GetProcAddress or every
indirect alias. See import-call-review.json for reviewed loop results.
The scan found 2,284 imported atomic calls, including 13 CompareExchange
calls. Three local loops were reviewed: WS2HELP RVAs 1F77/1FEC increment
only while the count is nonnegative; RPCRT4 RVA 2FAD9 links a node before
publishing it. None is approved for a simple INC/XCHG replacement.

INVISIBLE VALIDATION
All 4,224 cases for the six user prototypes passed at CPL3/IOPL0 in Unicorn,
including modeled preemption for InterlockedExchange. No full Windows
paging or multiprocessor execution is claimed. Another 6,336 cases for
12 primitives passed value and defined-flag checks. LOCK NEG writes the
correct value in all 528 Unicorn 2.1.4 cases but has 524 flag mismatches;
the failing result is preserved. Independent invisible QEMU TCG -cpu 486
execution at CPL3/IOPL0 confirmed NEG(1)=FFFFFFFF, EFLAGS=97, with and
without LOCK. This test did not use the Windows VM. CLI/STI #GP checks
and three register-bit-index 47 counterexamples also passed.

REPRODUCIBILITY
Attached scripts require the existing nt4-386-audit project, source images
and installed pefile, Capstone, Keystone and Unicorn libraries. This ZIP
contains no Windows binaries or disks and is not an installable patch.
All reported addresses are RVAs, not file offsets or loaded addresses.
'''
    sources='''
FUENTES / SOURCES (Intel primary documentation)
https://read.seas.harvard.edu/~kohler/class/aosref/i386.pdf
https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf
https://intel.github.io/SDM/instruction/CLI.html
https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf
'''
    counts='\nIMPORT SCAN COUNTS\n'+json.dumps(info,indent=2)+'\n'
    (OUT/'README-ES.txt').write_text(es+counts+sources,encoding='utf-8')
    (OUT/'README-EN.txt').write_text(en+counts+sources,encoding='utf-8')
    scripts=['audit_atomic_folds.py','audit_atomic_import_calls.py','refresh_atomic_fold_inventory.py',
             'test_ring3_atomic_family.py','test_user_atomic_candidates.py','check_lock_neg_qemu.py',
             'review_atomic_import_loops.py','document_atomic_fold_study.py']
    files=[(p,'reports/'+p.name) for p in sorted(OUT.iterdir()) if p.is_file() and p.name!='SHA256SUMS.txt']
    files += [(ROOT/n,'scripts/'+n) for n in scripts]
    sums=''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+name+'\n' for p,name in files)
    (OUT/'SHA256SUMS.txt').write_text(sums)
    files.append((OUT/'SHA256SUMS.txt','SHA256SUMS.txt'))
    target=ROOT/'NT4-386-atomic-folds-study.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p,name in files:z.write(p,name)
    with zipfile.ZipFile(target) as z:assert z.testzip() is None
    print(target, target.stat().st_size, hashlib.sha256(target.read_bytes()).hexdigest())

if __name__=='__main__':main()
