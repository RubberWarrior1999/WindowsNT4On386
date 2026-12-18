from atomic_ras_v42 import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    disk=ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img'
    fs=FAT16(disk);rows=[]
    try:
        for name in ['csrsrv.dll','kernel32.dll']:
            path='/WINNT/SYSTEM32/'+name.upper();data=fs.content(path);p=pefile.PE(data=data,fast_load=True)
            manifest=ROOT/'kernel-386-v20/user'/(name+'.atomic.json');m=json.loads(manifest.read_text())
            for op in m['operations']:
                old=bytes.fromhex(op['original_bytes']);native=op['native_rva'];comp=op['compat_atomic_rva']
                actual=p.get_data(native,len(old));ins=next(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(comp,16),comp,count=1))
                rows.append(dict(module=name,current_image_sha256=hashlib.sha256(data).hexdigest(),manifest=str(manifest),manifest_sha256=sha(manifest),
                    source_rva=op['rva'],native_rva=native,compat_rva=comp,expected_native=old.hex(),actual_native=actual.hex(),
                    native_copy_matches=actual==old,compat_instruction=ins.mnemonic+' '+ins.op_str,compat_bytes=ins.bytes.hex(),
                    source_entry_bytes=p.get_data(op['rva'],8).hex(),runtime_path_and_frequency='NOT_REVALIDATED',new_optimization=False))
    finally:fs.close()
    assert all(r['native_copy_matches'] for r in rows)
    save('native-copy-correlations.json',dict(rows=rows,local_bytes_only=True,no_runtime_route_certificate_inherited=True))
    save('INFORME-CIERRE-ES.md','''# Cierre NT4 v42 — atómicas y RAS

Véase [el informe técnico](INFORME-ES.md) y los contratos SMT para el alcance completo. Las diez regresiones y la preservación de las referencias pasaron. No se integraron cambios en Strict, el kernel ni la ISO.

La correlación final evita contar mejoras anteriores como nuevas: los cuatro XADD candidatos de CSRSRV en RVA 0xA0ED, 0xA11D, 0xA14D y 0xA17D coinciden con copias nativas conservadas por el parche v20; junto a ellas siguen presentes las instrucciones LOCK INC compatibles. El CAS de KERNEL32 en 0x5C0D1 pertenece a la copia nativa de InterlockedExchange, con su alternativa XCHG. Son correspondencias de bytes y manifiestos; no se heredan rutas efectivas ni frecuencias.

El otro bucle CAS de KERNEL32, 0x5143, está dentro de los bytes de la implementación original cuyo punto de entrada 0x5138 ya fue desviado. No se cuenta como #UD pendiente en la ruta canónica. Siguen sin cerrarse entradas alternativas, consumidores y ejecución efectiva. Por tanto, los seis candidatos estáticos sencillos no representan seis optimizaciones nuevas aprobadas.

Los cinco CMPXCHG8B siguen bloqueados por sus contratos de 64 bits. Las dos plantillas RAS de 32 bits son especificaciones sin soporte NT4 instalado; sus demostraciones cubren valores y flags, no recuperación real ni concurrencia del sistema. El modelo acotado de reinicio pasa 80 escenarios; no equivale a una validación del planificador.

La exclusión conservadora de cinco imágenes en el catálogo incluye HAL, NTOSKRNL, VGA y dos DLL bajo SPOOL/DRIVERS. La ubicación de estas últimas no demuestra su privilegio; ambas tenían cero coincidencias en el barrido, por lo que esa clasificación no cambia los 206 sitios. El catálogo bruto conserva todas las imágenes para futura revisión.

Quedan pendientes la certificación de código/lectores y caminos efectivos, la implementación de recuperación RAS por todas las rutas de retorno, y las mediciones nuevas PIT de Ring 3, Ring 0 y coste del planificador. No se declara una aceleración v42 ni se usan las cifras históricas del auxiliar CAS como mediciones nuevas. Se conserva el manejador general.
''')
    files=[OUT/'native-copy-correlations.json',OUT/'INFORME-CIERRE-ES.md',Path(__file__)]
    save('SUPPLEMENT-SEAL.json',dict(base_seal_sha256=sha(OUT/'EVIDENCE-SEAL.json'),artifacts=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p)) for p in files]))
    print('Native copies correlated; no new optimization counted')

if __name__=='__main__':main()
