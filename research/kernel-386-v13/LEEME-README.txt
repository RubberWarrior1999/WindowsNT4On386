Windows NT 4.0 / 386 - v13: CPU family guards
2026-11-28

ESPANOL

Objetivo: reservar los fallbacks del kernel para un 386. La version v12 ya
comprobaba el tipo 3 de NT (FS:[0x138]); v13 agrega deteccion independiente y
una salida directa a las rutinas nativas antes de entrar a los fallbacks.

Decision:
1. Si el tipo de CPU registrado por NT no es 3, usar NT nativo de inmediato.
2. Si es 3, comprobar si EFLAGS.ID (bit 21) puede cambiar, restaurando flags.
3. Solo si puede cambiar se ejecuta CPUID: hoja 0 confirma que existe hoja 1;
   hoja 1 obtiene familia base y, si base=15, suma la familia extendida.
   Se admite exclusivamente familia 3. Familias >=4 o desconocidas van a NT.
4. Sin CPUID, comprobar EFLAGS.AC (bit 18). Si cambia, corresponde a la clase
   486+ y se usa NT nativo. Si no cambia, se admite la ruta del 386.
5. Restaurar registros, flags y pila antes del salto. No cambiar el marco de
   excepcion durante la decision. Nunca emitir CPUID en un 386 sin soporte.

Dos puntos de entrada:
- #UD: en 386 conserva el dispatcher VGA y todos los sitios del shim v12.
  En CPU nativa reproduce TEST/JZ original y salta al manejador original de
  NT, sin recorrer los dispatchers de compatibilidad del parche.
- Fallo de pagina: en 386 conserva la envoltura COW v12. En CPU nativa salta
  directamente al MmAccessFault original con sus cuatro argumentos stdcall;
  no aplica la copia privada anticipada de COW del parche.

El bloque nuevo contiene 190 bytes, asignacion alineada de 192 bytes. Se
mantienen identicos los bytes del shim, COW y VGA v12 y las relocaciones. Se
actualizan dos saltos/CALL, encabezados PE, directorio de relocaciones y el
checksum. No se cambiaron las instrucciones de los DLL/controladores.
El helper ATAPI de GRUB y los antiguos cambios del cargador no se modifican;
este cambio de familia se aplica a los fallbacks del kernel NT.

Validacion: 3.744 casos de admision de CPU, 504 de las cinco Interlocked
completas de KERNEL32, 680 COW/ABI y 910 VGA = 5.838, todos correctos. Se
incluyen 486 sin CPUID, 486 con CPUID, familias 5, 6, 15, 16, 23 y 270,
hoja 1 ausente, familia desconocida y familia 3 sintetica con CPUID; se
comprueban tambien valores de tipo NT incorrectos o desconocidos.

Unicorn proporciona semantica; los perfiles ID/AC/CPUID se simulan de forma
explicita. No se afirma una prueba en un 386 fisico ni un arranque nuevo de
86Box. No se volvio a ejecutar toda la suite historica de instrucciones;
se comprobo que ese codigo sigue siendo identico a v12 y se ejecutaron las
regresiones indicadas entrando por los nuevos guards.

Instalado offline en vm/original-386/disk-386-v13.img. Es el mismo disco
final que antes se llamaba disk-386-v12.img, con el kernel actualizado; no
es un clon adicional ni una instalacion nueva. La configuracion 86box.cfg
ya apunta a v13. boot-cd-classic.img sigue siendo necesario para arrancar.
Se adquirio acceso exclusivo al disco, no cambio la FAT ni la asignacion de
clusters y se verificaron sin cambios todos los bytes ajenos al contenido
del kernel y su campo de tamano. Se guardo un undo de aproximadamente 1 MiB
en reports/kernel-v13-install (asignacion original, offsets y configuracion).

No se genero una ISO nueva: la ISO NT4 v12 ya no estaba en Descargas en esta
sesion. El cambio se entrega como kernels UP/MP, fuentes, manifiestos,
desensamblados y pruebas; esta aplicado al disco instalado de la VM.
Solo una CPU, RAM y builds exactas del proyecto. No hay soporte SMP ni una
promesa de compatibilidad general con cualquier build o procesador.

ENGLISH

Purpose: reserve NT kernel compatibility fallbacks for a 386. v12 already
checked NT's recorded CPU type 3 (FS:[0x138]); v13 adds independent hardware
admission and a direct native exit before entering compatibility handlers.

Decision:
1. If NT's recorded CPU type is not 3, take the native NT path immediately.
2. Otherwise test EFLAGS.ID bit 21 for mutability and restore flags.
3. Only when ID changes, execute CPUID. Leaf 0 must expose leaf 1. Leaf 1
   supplies base family; extended family is added only when base family=15.
   Admit only family 3. Family >=4 and unknown families use native NT.
4. Without CPUID, test EFLAGS.AC bit 18. Mutable AC identifies the 486+
   class and selects native NT; immutable AC admits the 386 path.
5. Restore live registers, flags and stack before dispatch. Do not alter
   the trap frame during classification. Never issue unsupported CPUID.

Two entries are guarded:
- #UD: 386 retains v12's VGA dispatcher and complete compatibility shim.
  Native CPUs replay the original TEST/JZ and continue in NT's original
  exception handler without traversing the patch's compatibility dispatch.
- Page faults: 386 retains the v12 COW wrapper. Native CPUs tail-jump to
  original MmAccessFault with its four stdcall arguments, bypassing eager
  COW privatization introduced by the compatibility patch.

The added block is 190 bytes in a 192-byte aligned allocation. Existing
v12 shim, COW/VGA bytes and relocation payloads are unchanged. Two redirects,
PE metadata, relocation directory location and checksum are updated. DLL
and driver instructions are unchanged. GRUB's ATAPI helper and earlier
loader edits are unchanged; this guard covers NT kernel fallbacks.

Validation: 3,744 CPU admission cases + 504 complete KERNEL32 Interlocked
cases + 680 COW/ABI cases + 910 VGA cases = 5,838 passing cases. Profiles
include 486 without/with CPUID, families 5/6/15/16/23/270, missing leaf 1,
unknown family and synthetic CPUID family 3, plus incorrect NT type values.
Unicorn supplies semantics; ID/AC mutability and CPUID are explicitly
modeled. No physical 386 or new 86Box boot was tested. The entire historical
instruction suite was not rerun; its v12 code is byte-identical and the
listed regressions were rerun through the new entry guards.

Installed offline into vm/original-386/disk-386-v13.img: the existing final
disk, formerly named disk-386-v12.img, with its kernel updated, not another
full clone. 86box.cfg now references v13; boot-cd-classic.img remains needed.
The update used an exclusive disk handle, unchanged FAT/cluster allocation,
and verification of every byte outside the kernel allocation and size
field. A roughly 1 MiB undo is retained under reports/kernel-v13-install.
No ISO was generated: the NT4 v12 ISO was no longer in Downloads. The release
contains UP/MP kernels, sources, manifests, disassembly and test evidence.
Scope remains the exact builds, one CPU and memory configuration of this
project; this is not SMP or general processor/build compatibility support.

REPRODUCTION / REPRODUCCION (from project root / desde el proyecto)
  python kernel_386_v13.py
  python test_cpu_family_v13.py
  python test_regressions_v13.py
  python install_kernel_v13.py          # inspection only / solo inspeccion
  python install_kernel_v13.py --apply  # offline update; already done here

The installer refuses another run after the update. Review the reports
rather than rerunning it against the current disk. The regression adapter
uses the retained v12 test sources. Dependencies remain pefile, Capstone,
Keystone and Unicorn from this project's existing tool directories.

REFERENCE / REFERENCIA
Intel SDM, Volume 1: EFLAGS.ID, EFLAGS.AC and processor identification:
https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf

RVA ADDRESSES / DIRECCIONES RVA
NTOSKRNL UP
  cpu_guard_ud_rva: 0xf2b40
  cpu_guard_cow_rva: 0xf2b6d
  cpu_detector_rva: 0xf2b90
  relocation_rva: 0xf2c00
  SHA256: c55d546a3677d801b0c5ff4bb5c0cf57de79cdf9ed417ef109eb3bd5386b4d77
NTKRNLMP (one CPU / una CPU)
  cpu_guard_ud_rva: 0xef900
  cpu_guard_cow_rva: 0xef92d
  cpu_detector_rva: 0xef950
  relocation_rva: 0xef9c0
  SHA256: 02d7ee7e3e60db593ae27ba67f2b9dc3a63e4775dbd32440162d0f1e095be7bf
