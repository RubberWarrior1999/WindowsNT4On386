"""Write bilingual research notes from verified guest evidence; no deployment."""
from cas_syscall_lab import *
import zipfile
def main():
    initial=json.loads((ROOT/'cas-syscall-lab/measurement.json').read_text())
    final=json.loads((ROOT/'cas-syscall-lab-quiet/measurement.json').read_text())
    a=initial['results'][0];b=final['results'][0];km=json.loads((ROOT/'cas-syscall-lab-quiet/cas-study.json').read_text())
    dest=ROOT/'Documentation/CAS-kernel-study';dest.mkdir(parents=True,exist_ok=True)
    table='\n'.join(f"  {r['name']}: {r['ticks']} ticks; {r['microseconds_per_operation']:.3f} us/operation" for r in b['phases'])
    sites='\n'.join('  '+k+' = '+hex(v) for k,v in km['kernel'].items() if k.endswith('_rva'))
    user='\n'.join('  '+k+' = '+hex(v) for k,v in km['user'].items() if k.endswith('_rva'))
    common=f'''
NT4 UP kernel: ImageBase 0x80100000; KERNEL32: 0x77f00000.
All offsets below are RVAs, not file offsets. Assembly and exact hashes are
in cas-study.json; relocation handling is in the supplied builder.
Kernel sites (final quiet prototype):
{sites}
KERNEL32 sites:
{user}

Measurements: 86Box 5.2, Am386 DX40 + 387, 32 MiB, single processor.
NtQueryPerformanceCounter frequency: {b['frequency_hz']} Hz.
20,000 operations/phase; timings include common loop/check overhead.
{table}
Success ratio old/new: {b['success_speedup']:.5f}x.
Failed-comparison ratio old/new: {b['failed_comparison_speedup']:.5f}x.
First instrumented, uncached design: {a['success_speedup']:.5f}x / {a['failed_comparison_speedup']:.5f}x.

Active v19 disk SHA256, checked after testing:
{final['active_v19_sha256']}
The six disposable VM clones were removed after capture/verification.
Prototype payloads, guest RAM captures, source and reports are retained.
Final research kernel SHA256: {km['kernel']['output_sha256']}
Research KERNEL32 SHA256: {km['user']['output_sha256']}

Primary references:
https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode
https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/buffer-handling
https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread
https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf
Current Microsoft docs are guidance, not evidence of NT4 binary layouts.
The actual service, trap frame, offsets, syscall IDs and MmAccessFault ABI
were checked against this project's NT4 SP6 binaries and captured guest RAM.
'''
    es='''INVESTIGACION: AUXILIAR DE KERNEL PARA INTERLOCKEDCOMPAREEXCHANGE
Fecha: 2026-12-02. PROTOTIPO AISLADO; NO ES UNA VERSION INSTALADA DEL PARCHE.

Resultado
Es viable evitar #UD en InterlockedCompareExchange de KERNEL32 mediante
una llamada de sistema hacia un auxiliar de kernel. La comparacion y la
escritura se realizan con interrupciones desactivadas en un solo 386.
La ruta 486 y superior sigue ejecutando el CMPXCHG original en RVA 0x5159.
Los tiempos son de emulacion, no una promesa sobre hardware real ni sobre
la velocidad global de Windows. Los resultados numericos aparecen abajo.

Diseno exacto
KERNEL32 RVA 0x514c: los primeros 8 bytes saltan al selector. En un 486+
el selector salta a un gateway que reproduce esos 8 bytes y continua en
0x5154. Permanecen intactos MOV EAX,[ESP+12], NOP, CMPXCHG [ECX],EDX y RET 12.
En un 386 se llama al IAT existente de NtQuerySystemInformation mediante
INT 2E. Se usa exclusivamente la clase privada 0x386ca500 y sus cuatro
argumentos escalares: clase, destino, valor nuevo, comparando.
No se modifica la SSDT ni la IDT. Se interceptan 6 bytes de la entrada
NtQuerySystemInformation RVA 0x588bc. Las clases ordinarias reproducen
MOV EAX,FS:[0] y continuan en 0x588c2, conservando el comportamiento original.

El puente exige PreviousMode usuario, un KTRAP_FRAME real coincidente con
Thread.TrapFrame, CS 0x1b, VM=0 y KeNumberProcessors=1. Verifica una CPU 386;
la variante final guarda esa decision (0 sin inicializar, 1 compatible,
2 nativa) para evitar repetir la deteccion por llamada. El selector de
KERNEL32 conserva su cache independiente. No hay emulacion en Ring 3 con CLI.

Protocolo de resultados
El llamador pone CF=1 antes de la llamada. El auxiliar devuelve en EAX
el valor anterior y limpia CF en el EFLAGS guardado del marco de sistema.
En un error pone CF=1 y EAX=NTSTATUS. Esto distingue un dato valido como
0xc0000005 de un error con el mismo numero. KERNEL32 comprueba CF antes
de reconstruir ECX, EDX y las banderas aritmeticas con CMP comparando,EAX.

Memoria y atomicidad
Se guarda/restaura IF; la comparacion y escritura ocurren bajo CLI. Se
verifica destino >=0x10000, fin sin desbordamiento y fin<MmUserProbeAddress.
Se revisan PDE y PTE de todas las paginas: presentes, usuario, escritura,
sin paginas grandes, PFN dentro de 32 MiB y fuera del hueco 0xa0000..0xfffff.
Si falta residencia o escritura se invoca MmAccessFault(Store=1, direccion,
KernelMode=0, TrapInfo=NULL) con interrupciones habilitadas; se vuelve a CLI
y se revalidan TODAS las paginas antes de leer o escribir. Hay 6 reintentos
acotados. Una comparacion fallida tambien prepara y escribe el valor anterior:
no se omite la exigencia de escritura de CMPXCHG. La paginacion normal sigue
existiendo; se elimina la excepcion de instruccion no valida, no toda excepcion.

Pruebas completadas
Unicorn: 864 casos del auxiliar, 234 del selector final y 2.496 del envoltorio
en CPL3/IOPL0, mas 4 casos de propagacion del estado de error. Dos bases de
kernel, dos bases de DLL, 13 perfiles de CPU. Se revisan valor anterior,
memoria, todas las banderas aritmeticas, registros conservados, pila, IF,
permisos, limites, cruce de pagina, revalidacion, errores y cache caliente.
La llamada de sistema y el gestor de memoria estan modelados en estos casos.
El banco de pruebas tiene ademas una verificacion de flujo con 80.065 CAS.

Windows NT real dentro de los emuladores: ambos prototipos arrancaron en
386/86Box y 486/QEMU sin BSOD; se observaron CSRSS, WINLOGON, SERVICES y LSASS.
La variante instrumentada conto exactamente 8.000 #UD en la referencia y
8.000 llamadas al auxiliar sin #UD en sus bloques medidos. El 486 no llamo
al auxiliar y no genero #UD. La variante final conserva el hook #UD de v19
sin instrumentar y no incrementa contadores de CAS durante la medicion.
En ambos se comprobo la consulta publica SystemBasicInformation (44 bytes),
una comparacion sobre dos paginas demand-zero nuevas (2 resoluciones reales
en el 386) y el rechazo del puntero nulo mediante el protocolo privado.
Los bytes cargados del selector y del CMPXCHG original se compararon con
los archivos. 86Box uso un escritorio privado nunca activado; QEMU display=none.

Limites pendientes antes de integrar
El error del envoltorio llama a RtlRaiseStatus; todavia no reproduce el PC,
contexto y parametros exactos de una violacion de acceso nativa. Copy-on-write
se modelo en pruebas unitarias; falta una prueba real de vistas compartidas
y PAGE_WRITECOPY. El dominio es el kernel UP concreto, un 386 y RAM ordinaria
de 32 MiB; CLI no excluye escritores NMI/DMA ni otros procesadores. No se
probo hardware fisico. El 486 mantiene la instruccion nativa, pero el selector
agrega instrucciones; no se promete costo cero. Por estas razones la v19
definitiva sigue activa y no se genero una ISO ni se publico una nueva version.

Reproduccion
Se requieren el proyecto y la v19 existentes. Ejecutar cas_syscall_lab.py,
cas_lab_benchmark.py y los tres test_cas*.py; prepare_cas_lab.py solo permite
clones con nombres de laboratorio y verifica el hash fuente y los bytes ajenos.
Para la variante final establecer NT4_CAS_LAB_OUTPUT=cas-syscall-lab-quiet.
boot_cas_lab.py ejecuta las pruebas invisibles; analyze_cas_lab.py comprueba
las capturas. El WINLOGON de laboratorio contiene el banco de pruebas y no
debe copiarse a la VM definitiva. Los archivos del ZIP son de investigacion.
El primer intento de alojar el banco en CSRSS se descarto: KERNEL32 todavia
no estaba cargada. Solo las capturas boot2 y cas-quiet sustentan los resultados.
'''
    en='''RESEARCH: KERNEL HELPER FOR INTERLOCKEDCOMPAREEXCHANGE
Date: 2026-12-02. ISOLATED PROTOTYPE; NOT AN INSTALLED PATCH RELEASE.

Result
KERNEL32 InterlockedCompareExchange can avoid #UD through a system call to
a kernel helper. Comparison and store run with interrupts disabled on one
386. The 486+ branch still executes the original CMPXCHG at RVA 0x5159.
These are emulator measurements, not physical hardware or system-wide speed
claims. Exact measured results follow below.

Exact design
The first 8 bytes at KERNEL32 RVA 0x514c detour to a CPU selector. The native
branch replays those 8 bytes and resumes at 0x5154. MOV EAX,[ESP+12], NOP,
CMPXCHG [ECX],EDX and RET 12 remain unchanged. The 386 branch uses the existing
NtQuerySystemInformation IAT and INT 2E with private class 0x386ca500 and
four scalar arguments: class, destination, exchange, comparand.
No SSDT or IDT changes. A 6-byte detour at the actual kernel service entry
RVA 0x588bc preserves MOV EAX,FS:[0] and resumes at 0x588c2 for ordinary calls.

The gate requires user PreviousMode, a genuine frame matching Thread.TrapFrame,
CS=0x1b, VM=0 and KeNumberProcessors=1, and verifies the actual CPU is a 386.
The final variant caches CPU admission (0 uninitialized, 1 compatible,
2 native); KERNEL32 keeps its own selector cache. No Ring 3 CLI is used.
The caller sets CF before entering the system. The helper returns the old
word in EAX and clears saved user CF; errors set CF and return NTSTATUS.
Thus an old value 0xc0000005 is distinguishable from the same numeric error.
The wrapper checks CF, reloads ECX/EDX, and reconstructs CMPXCHG flags with
CMP comparand,EAX before RET 12.

Memory and atomicity
IF is saved/restored; compare/store occur under CLI. Both operand pages are
validated: user range above 64 KiB, no overflow, below MmUserProbeAddress,
present user-writable PDE/PTE, no large pages, ordinary PFNs below 32 MiB,
excluding 0xa0000..0xfffff. Absent/nonwritable mappings call native
MmAccessFault(Store=1,address,KernelMode=0,TrapInfo=NULL) with IF enabled.
The helper returns to CLI and revalidates ALL pages before accessing data,
with 6 bounded retries. Failed comparisons still prepare/write the old word.
Normal paging remains; the avoided exception is the invalid-instruction #UD.

Completed checks
Unicorn executes 864 helper cases, 234 final gate cases, 2,496 CPL3/IOPL0
wrapper cases and 4 error-status cases, across 13 CPU profiles and two kernel
and DLL bases. Values, memory, arithmetic flags, preserved registers, stack,
IF, limits, permissions, page crossings, revalidation and warm admission are
checked. Syscall and memory-manager boundaries are modeled in these tests.
The benchmark control-flow model also verifies 80,065 CAS calls.

Actual NT4 guests booted with both variants on invisible 386/86Box and
486/QEMU tests without BSOD; CSRSS, WINLOGON, SERVICES and LSASS remained active.
The instrumented variant observed exactly 8,000 reference #UD events and
8,000 helper calls with zero #UD in its timed helper blocks. The 486 used
no helper and generated no #UD. The final timing variant leaves the v19 #UD
hook unchanged and disables the helper-call counter during timing.
Both check public SystemBasicInformation (44 bytes), a new demand-zero
two-page operand (two actual memory-manager resolutions on the 386), and
private-protocol null-pointer rejection. Loaded selector/original CMPXCHG
bytes match the payload. 86Box uses a never-activated private desktop;
QEMU uses display=none.

Remaining integration limits
The error wrapper uses RtlRaiseStatus; exact native access-violation PC,
context and parameters are not implemented. COW is modeled, not tested with
real shared PAGE_WRITECOPY section views. This targets this exact UP kernel,
one 386, 32 MiB ordinary RAM, and no NMI/DMA writers. CLI does not exclude
other CPUs or NMI/DMA agents. Physical hardware was not tested. The 486
selector adds instructions despite retaining native CMPXCHG, so zero overhead
is not claimed. Active v19 remains unchanged; no ISO or release was produced.

Reproduction
Requires the existing project/v19 inputs. Run cas_syscall_lab.py,
cas_lab_benchmark.py, the three test_cas*.py checks, prepare_cas_lab.py,
boot_cas_lab.py and analyze_cas_lab.py. For the final variant set
NT4_CAS_LAB_OUTPUT=cas-syscall-lab-quiet. Named test clones enforce source
hashes and unchanged unrelated disk bytes. The research WINLOGON contains
the benchmark and must not be copied into the definitive VM.
The first CSRSS-hosted benchmark was discarded because KERNEL32 had not yet
loaded. Only boot2 and cas-quiet captures support the reported measurements.
'''
    (dest/'ESTUDIO-ES.txt').write_text(es+common,encoding='utf-8');(dest/'STUDY-EN.txt').write_text(en+common,encoding='utf-8')
    paths=[(dest/'ESTUDIO-ES.txt','ESTUDIO-ES.txt'),(dest/'STUDY-EN.txt','STUDY-EN.txt')]
    for variant in ['cas-syscall-lab','cas-syscall-lab-quiet']:
        folder=ROOT/variant
        for name in ['cas-study.json','benchmark.json','unit-tests.json','user-tests.json','measurement.json','ntoskrnl.exe','user/kernel32.dll','user/winlogon.exe']:
            paths.append((folder/name,variant+'/'+name))
    for name in ['cas_syscall_lab.py','cas_lab_benchmark.py','test_cas_syscall_lab.py','test_cas_lab_user.py','test_cas_lab_benchmark.py','prepare_cas_lab.py','boot_cas_lab.py','analyze_cas_lab.py','document_cas_lab.py']:
        paths.append((ROOT/name,'scripts/'+name))
    manifest={name:sha(path.read_bytes()) for path,name in paths}
    archive=ROOT/'NT4-386-CAS-kernel-research.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
        for path,name in paths:z.write(path,name)
        z.writestr('SHA256.json',json.dumps(manifest,indent=2)+'\n')
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for name,h in manifest.items():assert sha(z.read(name))==h
    print('Bilingual research notes and verified archive',str(archive),archive.stat().st_size,sha(archive.read_bytes()))
if __name__=='__main__':main()
