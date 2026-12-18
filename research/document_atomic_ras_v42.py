from atomic_ras_v42 import *
import unittest,io

def main():
    import test_atomic_ras_v42
    stream=io.StringIO();test=unittest.TextTestRunner(stream=stream,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(test_atomic_ras_v42))
    assert test.wasSuccessful(),stream.getvalue()
    save('regressions.json',dict(passed=True,count=test.testsRun,output=stream.getvalue(),scope='Z3 and bounded abstract models, not hardware/NT fault injection'))
    sites=json.loads((OUT/'qualified-user-sites.json').read_text());proofs=json.loads((OUT/'proofs.json').read_text());inter=json.loads((OUT/'interleavings.json').read_text())
    # Verify immutable predecessors without publishing over their manifests.
    from v41_common import preserve
    preservation=preserve()
    seal=json.loads((ROOT/'superopt-v41/EVIDENCE-SEAL.json').read_text())
    checked=[dict(path=r['path'],passed=sha(ROOT/r['path'])==r['sha256']) for r in seal['artifacts']]
    assert all(r['passed'] for r in checked)
    save('preservation.json',dict(prior=preservation,v41=checked,passed=True))
    counts='\n'.join(f'| {name} | {count} |' for name,count in sorted(sites['status_counts'].items()))
    candidates=[r for r in sites['sites'] if r['status'] in ['xadd_dead_output_candidate','exchange_loop_candidate','direct_rmw_candidate','64_bit_requires_separate_proof']]
    table='\n'.join(f"| {r['module']} | {r['rva_hex']} | `{r['bytes']}` | {r['status']} |" for r in candidates)
    save('INFORME-ES.md',f'''# NT4 v42 — atómicas de usuario y RAS

Investigación experimental independiente. **Cero sitios integrados**, cero cambios en Strict, núcleo o ISO. El inventario usa la copia v41 conservada, SHA-256 `{sites['disk_sha256']}`, comprobada antes y después. Los binarios cargados y especializados pueden diferir de sus imágenes en disco; este pase examina la imagen en disco. No se heredan frecuencias de ejecuciones anteriores.

## Resultados verificables

Se analizaron {len(sites['images'])} imágenes con posibles instrucciones de interés y {len(sites['sites'])} coincidencias decodificadas. Se guardan RVA, bytes, contexto, hash y análisis previo de liveness en `qualified-user-sites.json`; el barrido bruto se conserva en `current-user-sites.json`. Son coincidencias de secciones ejecutables: los destinos indirectos, datos intercalados, lectores y alcanzabilidad siguen abiertos. Las imágenes auxiliares U40OLD/U40NEW son fixtures del ensayo; no deben contarse como oportunidades adicionales del sistema ni como frecuencias observadas.

| Clasificación estática | Cantidad |
| --- | --- |
{counts}

| Módulo | RVA | Bytes actuales en disco | Estado |
| --- | --- | --- | --- |
{table}

Se ejecutaron {len(proofs['rows'])} consultas Z3, con archivos SMT persistentes y contraejemplos conservados. UNSAT certifica exclusivamente el contrato de valores indicado en cada consulta. No certifica permisos, concurrencia completa, igualdad de todos los flags ni alcanzabilidad de un sitio. Varias comprobaciones expresan lemas de commit en SSA: se deben componer con la prueba del bucle y de todas sus salidas antes de aprobarlo.

La revalidación histórica de 205 sitios conservó 194 instrucciones y contextos guardados; seis conservan la instrucción pero cambiaron su contexto y cinco cambiaron los bytes del sitio. Esto se registra en `historical-byte-revalidation.json`; ninguna categoría hereda certificados ni frecuencias.

## Sustituciones preferentes

1. XADD con resultado anterior muerto: LOCK ADD conserva el cálculo y las banderas aritméticas de la suma, mientras el registro de origen debe estar muerto o restaurarse. Comprobar que ese registro no cambie la dirección efectiva. Para INC se necesita además CF muerto o reconstruido. DEC frente a ADD -1 necesita revisar CF y AF; SUB con argumento negado no conserva automáticamente todas las banderas de ADD.
2. Bucle CAS que termina escribiendo un valor independiente del observado: XCHG memoria puede proporcionar el valor anterior sin #UD. Un CAS condicional aislado no equivale a intercambio incondicional. Los resultados, flags y salidas de fallo deben comprobarse a nivel de función.
3. Bucles CAS de suma, resta y máscaras: LOCK ADD/SUB/INC/DEC/AND/OR/XOR pueden dar el mismo commit cuando el valor anterior completo no se necesita. El CAS exitoso deja flags de comparación iguales; la instrucción sustituta deja otros flags. Exigir liveness o reconstrucción, además de invariantes, ausencia de efectos por intento y equivalencia de todas las salidas.
4. BTS/BTR/BTC recuperan un bit anterior en CF. No recuperan el DWORD. Un índice en registro puede seleccionar otro DWORD de la cadena de bits: demostrar dirección, anchura y rango, además de flags definidos. No convertir comparaciones de propiedad del DWORD completo en pruebas de un bit.
5. CMPXCHG8B: un lema permite reducir valores si la mitad alta esperada coincide con una mitad alta constante e invariable y la nueva mitad alta permanece igual. Exige prueba de TODOS los escritores, accesos solapados y lectores, más el contrato original de ocho bytes, permisos, COW y fallos. La reducción no está aprobada. Dos stores de 32 bits no constituyen commit de 64 bits; incluso un lector puede observar una mitad nueva y otra antigua.

El [manual 80386, LOCK](https://www.scs.stanford.edu/05au-cs240c/lab/i386/LOCK.htm) documenta las familias bloqueadas y XCHG de memoria. Son utilizables en Ring 3; CLI/STI no son una alternativa ordinaria de usuario. No se utiliza la disponibilidad de LOCK para inferir que una transformación concreta sea equivalente.

## RAS en NT4 UP/386: viabilidad condicionada

La idea es viable como nuevo subsistema del núcleo para rangos certificados con una escritura final de DWORD, pero no existe aún una implementación NT4 validada en esta revisión. [NetBSD rasctl(2)](https://man.netbsd.org/NetBSD-8.1/rasctl.2) exige secuencias reiniciables sin efectos previos al store final. Su [kern_ras.c](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/kern/kern_ras.c) muestra registro, publicación y búsqueda de intervalos abiertos en sus extremos. Esto orienta el diseño; no demuestra que las mismas rutas de recuperación existan en NT4.

Contrato propuesto: entrada única, destino alineado en RAM ordinaria, fuentes estables, sin MMIO, pila modificada ni stores intermedios, sin llamadas/syscalls dentro del rango. El inicio recarga el estado compartido y recomputa cada registro temporal antes de leerlo. Rebobinar EIP sobre una secuencia que ya destruyó un argumento es incorrecto. Flags de entrada consumidos necesitan preservación demostrada; los de salida se recomputan. Para CAS genérico debe mantenerse la intención de escritura también en fallo: una rama que omite el store puede suprimir una excepción o COW del original. No aprobar ese camino sin prueba específica.

El store final es el punto de linealización. El PC después del store queda fuera del rango reiniciable: reiniciar ahí duplicaría la operación. Deben verificarse los límites por instrucción, el fault EIP del store y la publicación de las salidas. Una falta de página o COW anterior al commit requiere resolver normalmente y volver a cargar el valor si otro actor pudo intervenir. Un acceso inválido conserva la excepción y su contexto lógico; no se debe convertir en reintento infinito ni ocultarlo. Los errores definitivos requieren un contrato de traducción/aborto explícito.

Cambios que deben auditarse en cada build de NT4:

- Planificador y cambios de contexto, incluida la restauración efectiva del trap frame de usuario; SwapContext aislado no cubre todas las rutas.
- Retornos por IRQ, excepciones y page faults, APC de usuario, callbacks, entrega SEH, debugger, NtContinue, restauración de contexto y creación/reanudación de hilos. Un contexto guardado anidado no puede reanudar un intento obsoleto después de ejecutar código externo. Los nombres son rutas a localizar, no offsets certificados.
- Registro por proceso usando identidad de imagen, hash y base cargada; intervalos reubicados, generaciones y referencias a mappings. Publicación atómica de metadatos residentes, búsquedas acotadas y sincronización al retirar, descargar, remapear o modificar código. Prohibir solapamientos, overflow, rangos de kernel y registros que permitirían alterar CS/SS/EFLAGS privilegiados.
- Preservar argumentos, registros no volátiles, pila y segmentos. Una comprobación de rango no autoriza sustituir arbitrariamente el contexto: cada descriptor necesita un contrato de reinicio validado. Mantener aislamiento Ring 0/Ring 3 y validación de la CPU UP efectiva.
- Depuración funcional del código modificado: definir aborto/fallback ante TF, breakpoints y cambios de contexto. No copiar silenciosamente la supresión de trampas que aparece en [NetBSD i386 trap.c](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/arch/i386/i386/trap.c). La línea Performance permite otros límites, pero exige que el depurador siga funcionando.

Interrupciones y otros actores importan incluso con un solo núcleo. Un ISR, DPC, acceso del núcleo a memoria de usuario, otro proceso con mapping compartido, depurador o DMA puede invalidar el intento sin cambiar de hilo. Debe demostrar exclusión o abortar/reiniciar antes de regresar. RAS no proporciona LOCK de bus ni es apto automáticamente para SMP o dispositivos. Tampoco elimina ABA de un protocolo basado sólo en valores.

## Plantillas experimentales sin instalar

`ras-templates.json` conserva dos secuencias ensambladas: fetch-add32 (8 bytes) y compare-exchange32, con instrucciones, límites y punto de commit. Los argumentos permanecen en EDI/EBX/ECX y cada reintento redefine EAX/EDX. Los dos contratos de resultado y seis flags definidos dieron UNSAT; no certifican fallos ni concurrencia. Sin registro y soporte del núcleo, ejecutar estas secuencias NO proporciona atomicidad.

## Concurrencia y regresiones

El modelo SC acotado comprueba {inter['checked_with_restart']} escenarios de dos hilos y tres instrucciones por intento, con ambos commits, entradas iniciales 0..3 y todos los órdenes de ejecución. El reinicio en cambios antes del commit conserva ambas actualizaciones; sin reinicio aparecen {inter['without_restart_failures']} resultados incorrectos. Esto verifica el modelo declarado, no el planificador NT4 ni todos los interleavings posibles con excepciones.

Se conservan diez pruebas permanentes: respuestas SMT y contraejemplos, intercalaciones acotadas, store de 64 bits rasgado, extremo de commit excluido, COW con temporal obsoleto, intención de escritura de CAS fallido, ABA, escritor ajeno al spinlock bloqueo de promoción y contratos de las dos plantillas RAS sin instalar. Los casos de memoria de estas pruebas son modelos de contrato; faltan inyección real en Windows y certificación por dirección física/alias. Un spinlock privado no protege accesos ajenos: sólo puede admitirse si todos los lectores/escritores pertinentes respetan su protocolo y se resuelve el ciclo de vida, reentrada, excepciones y terminación del propietario.

## Medición y decisión

`measurement-register.json` distingue los resultados históricos del auxiliar CAS y las pruebas CPL3 de mediciones nuevas. **No hay nuevas mediciones PIT v42** de Ring 3, RAS ni coste del planificador; todos esos campos siguen NOT_MEASURED. Los lemas y la eliminación estática de #UD no constituyen una mejora de rendimiento medida. No se reutilizan cifras históricas como resultados de esta revisión.

La matriz pendiente requiere, con CPU/frecuencia efectiva verificadas y A/B balanceado, manejador #UD actual, instrucción inline, auxiliar CPL3 y RAS en memoria alineada, contención, fallo/success, page fault y COW. QPC de Windows debe calibrarse con PIT. Medir separadamente Ring 0, Ring 3 y lookup del planificador con cero/uno/múltiples rangos, hit/miss, sin mezclar tiempo inclusivo con coste exclusivo ni restar otra vez optimizaciones ya activas. Medir una ROM Ring 0 no sustituye el benchmark de usuario. Hasta implementar y validar recuperación RAS, su coste y rentabilidad permanecen desconocidos.

## Reproducción y obligaciones

Ejecutar `python atomic_ras_v42.py` (o los lemas mediante importación y `python atomic_ras_fast_scan_v42.py` para omitir recursos ajenos), `python ras_templates_v42.py`, `python qualify_atomic_user_v42.py`, luego `python -m unittest test_atomic_ras_v42.py` y `python document_atomic_ras_v42.py` desde el proyecto. Los archivos resultantes son inmutables; usar otro directorio/revisión para cambios. No se crean discos ni ISO en este pase. Preservación: 54 protegidos, sello v40 y los {len(checked)} artefactos del sello v41 comprobados.

Prioridad siguiente: cerrar código real y consumidores de las coincidencias, modelar todos los registros/flags y memoria de los candidatos concretos, obtener frecuencia efectiva por RVA, y sólo después medir payloads aislados. RAS requiere inventario completo de salidas/retornos y pruebas de recuperación antes de insertar hooks. Se conserva el manejador general para cualquier caso sin sustitución demostrada. No se autoriza promoción de estas hipótesis.
''')
    paths=[p for p in OUT.rglob('*') if p.is_file() and p.name!='EVIDENCE-SEAL.json']+[ROOT/n for n in ['atomic_ras_v42.py','test_atomic_ras_v42.py','document_atomic_ras_v42.py','ras_templates_v42.py','qualify_atomic_user_v42.py','revalidate_atomic_history_v42.py','atomic_ras_fast_scan_v42.py']]
    save('EVIDENCE-SEAL.json',dict(artifacts=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=p.stat().st_size) for p in sorted(paths)],production_eligible=False))
    print(json.dumps(dict(report=str(OUT/'INFORME-ES.md'),tests=test.testsRun,sites=len(sites['sites']),preserved=True)))

if __name__=='__main__':main()
