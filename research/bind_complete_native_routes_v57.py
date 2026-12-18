"""Complete instruction extents in three sealed captures; no VM or replay."""
from v57_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    stock_path=ROOT/'performance-v55/original-sources/ntoskrnl.exe'
    assert sha(stock_path)=='183a4fc39c70fd03e781debd290b64c28ffccab536b575de63855f3da2b04a59'
    current_path=REF/'sources/ntoskrnl.exe';stock=pe(stock_path.read_bytes());current=pe(current_path.read_bytes())
    extent=read(ROOT/'performance-v55/native-complete-CFG-extents-r3.json')
    specs=[(r['kind'],r['RVA'],r['complete_CFG_extent_bytes'])for r in extent['rows']]
    assert len(specs)==6
    md=Cs(CS_ARCH_X86,CS_MODE_32);bodies=[]
    for kind,start,length in specs:
        raw=current.get_data(start,length);assert raw==stock.get_data(start,length)
        ops=list(md.disasm(raw,start));assert sum(i.size for i in ops)==length
        bodies.append(dict(name=kind,RVA=start,bytes=length,sha256=hashlib.sha256(raw).hexdigest(),
            original_NT4_bytes_equal=True,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops]))
    captures=[]
    for name in ['context-profile386-r1','prefix-TF386-r1','prefix-TF386-r2']:
        folder=OUT/name/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
        assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16)
        rows=[]
        for body in bodies:
            raw=cap.read(base+body['RVA'],body['bytes'])
            assert hashlib.sha256(raw).hexdigest()==body['sha256']
            rows.append(dict(name=body['name'],RVA=body['RVA'],bytes=body['bytes'],sha256=body['sha256'],complete_body_original_disk_resident_equal=True))
        captures.append(dict(cohort=name,RAM_sha256=meta['ram_sha256'],kernel_base=base,bindings=rows))
    references=['native-contract-summary.json','native-contracts/SListPush-stack-copy-alternative-rejection.json',
        'native-architectural-access-frontiers.json','stock-CPU-selection-binding.json','native-complete-CFG-extents-r3.json']
    emit('complete-native-route-three-capture-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_kernel_sha256=sha(stock_path),installed_kernel_sha256=sha(current_path),bodies=bodies,captures=captures,
        complete_push_RET_imm16_all15bytes_included=True,Compare64_complete50byte_CFG_extent_included=True,
        older_truncated_origin_windows_not_reused_as_complete_extent=True,
        prior_accepted_proofs_and_rejections_reused=[dict(path='performance-v55/'+n,sha256=sha(ROOT/'performance-v55'/n))for n in references],
        original_selection_vs_adaptation_distinction='These six bodies are original NT4; their runtime availability/selection is separately bound by original initialization and observed branch records. New scalar compatibility workers and PrepareWrite are adaptations.',
        no_whole_image_or_per_hit_epoch_identity_inferred=True,no_CPU_VM_or_solver_replay=True,no_new_patch=True))
    doc='''# Garantías de las rutas nativas activas — v57

Los seis cuerpos nativos completos coinciden byte a byte entre NT4 original, referencia instalada y tres capturas cerradas v57. Se incluyen los 15 bytes completos de SList Push y los 50 del CFG de Compare64; no se reutilizan los antiguos prefijos truncados como prueba del cuerpo completo.

| Ruta | Sincronización y memoria | FLAGS y registros | Excepciones y depuración |
|---|---|---|---|
| SList Pop UP | PUSHFD/CLI antes de leer la cabeza; copia Next mediante PUSH/POP de memoria y decrementa el DWORD de contador; POPFD al salir. La rama vacía no toca el nodo. | Devuelve la cabeza anterior en EAX; conserva los otros registros según la secuencia original y restaura las FLAGS guardadas. | Hay accesos tanto DS como SS; conservar el resultado no elimina los posibles fallos de cabeza, nodo o pila. |
| SList Push UP | PUSHFD/CLI; copia la cabeza antigua a Next mediante pila, publica la cabeza nueva e incrementa el DWORD del contador; POPFD. | Conserva EAX y los registros de entrada usados como punteros; RET 4 mantiene la limpieza original. | Sustituir la copia por un registro temporal puede alterar registros, residuo de pila y fronteras de fallo. El rechazo v55 se conserva y no se repite. |
| CompareExchange64 UP | Lee operandos de intercambio/comparación antes de CLI; compara el destino y escribe sus dos mitades o relee el destino dentro de la región excluida. | Restaura FLAGS anteriores a las comparaciones; no devuelve automáticamente el ZF de CMPXCHG8B. Preserva los registros que salva y conserva la ABI original. | Las lecturas previas a CLI son parte del contrato original; no se inventa una instantánea atómica de todas las fuentes. La recuperación debe corresponder al PC de cada versión. |
| AddLargeInteger UP | Guarda FLAGS después de SUB ESP,8; CLI cubre lectura, suma con acarreo y dos escrituras del destino; POPFD precede al epílogo local. | Devuelve el valor anterior de 64 bits. Las FLAGS restauradas proceden de la asignación de pila, no de ADD/ADC ni de una suposición sobre las FLAGS de entrada. | POP del candidato modifica la progresión intermedia de ESP; la vivacidad y los cuatro puntos de lectura están documentados por separado. |

La garantía UP excluye interferencia ordinaria del mismo procesador mientras IF=0, dentro de los supuestos originales de memoria residente, propiedad y vida útil. No transforma dos escrituras de 32 bits en una transacción de bus de 64 bits. NMI, DMA, otros procesadores y escritores externos requieren sus propios protocolos. CLI y un bloqueo de bus no son intercambiables; [Intel documenta CLI](https://www.scs.stanford.edu/05au-cs240c/lab/i386/CLI.htm) y [LOCK](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm) como mecanismos distintos.

Las imágenes de PUSHFD/POPFD conservan las limitaciones arquitectónicas de RF/VM ya registradas en el proyecto; no se promete una identidad ciega de todos los bits. Una traza TF distinta es compatible si cada versión se detiene y reanuda correctamente. La prueba CPL3 v57 ya demuestra esa posibilidad en su dominio; CPL0/KD/NMI y la recuperación completa mantienen obligaciones específicas.

No se infiere una barrera de memoria universal de una API posterior de Windows a partir de estos bytes de NT4. Se conserva el orden de accesos original, los permisos y la región crítica; los contratos MP, MMIO o de nuevos proveedores necesitan evidencia independiente.

[Binding de tres capturas](complete-native-route-three-capture-binding.json) · [Selección y frecuencia](RUTAS-ACTIVAS-Y-FRECUENCIA-v57-ES.md) · [Fronteras AddLarge](AddLarge-pop/fault-frontiers/summary.json)
'''
    put(OUT/'GARANTIAS-RUTAS-ACTIVAS-v57-ES.md',doc.encode('utf-8'))
    print('Six complete original native bodies bound in three sealed v57 captures; old contracts/rejection reused, no execution replay',flush=True)


if __name__=='__main__':main()
