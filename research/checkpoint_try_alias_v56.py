from v56_common import *
from checkpoint_preparewrite_v56 import append_once

def main():
    queue=read(OUT/'research-queue.json');queue.update(updated_UTC=utcnow(),new_independent_input_cases=7424,
        compare64_alias='Compare64-alias/summary.json',compare64_alias_oracle='Compare64-alias/independent-byte-oracle.json',
        actual_Try_assistant='NTDLL-Try/worker-normal-contract-r2.json',actual_Try_oracle='NTDLL-Try/worker-independent-byte-oracle-r2.json',
        Try_first_fragment_excluded_actual_frame='NTDLL-Try/worker-domain-revision-r2.json')
    mutable('research-queue.json',queue)
    emit('checkpoint-metadata-erratum.json',dict(
        affected_field='accepted_tests_not_replayed in earlier v56 research checkpoint manifests',
        correction='The field was overbroad and incorrect for15 accidentally repeated formal region queries. Accepted CPU/PIT/OS campaigns were not replayed.',
        full_attempt_record='PrepareWrite/attempt-history.json',old_manifests_retained_immutable=True,
        current_checkpoint_fields_separate_CPU_PIT_OS_from_formal_exception=True))
    append_once(ROOT/'CURRENT-STATE.md','## v56: alias de Compare64 y trabajador real de NTDLL TryEnter',
        'Compare64 añade cuatro particiones de punteros iguales a las ocho familias previas: target=desired, target=comparand, desired=comparand, todosiguales. '
        'Se conserva alineación8 y se prueba memoria física única;512casos nuevos verifican pila y snapshots antes deCLI, con escrituras bajoIF0. '
        'TryEnter originalNTDLL7708..7754 coincide en disco/original/RAM de7procesos presentes;7ventanas del asistente kernel coinciden disco/RAM. '
        'Ruta condicional deCS1B:40B03→F5670→F2B40→F2800→DBE40→EA31D→EA981→EAAA1→3F844, sólo tras guardas pertinentes. '
        'Las84tentativas v55 en7716 no se convierten en frecuencia medida de commitsEAAA1: esos sitios no estaban sondeados. '
        'El primer trabajador formal/oráculo256 usaba ESP separado deEBP y excluía el marco real; resultados válidos sólo para ese fragmento, conservados. '
        'Auditoría del prólogo40AAF/40AE5/40AF5 y revisiónr2: ESP=EBP, IF0/DF0, scratchEBP-4 y framehasta+78;2caminos normales y256casos nuevos con página unificada. '
        'Se conservan todos los bits noaritméticos deFLAGS guardadas, incluidoRF/TF como imagen; EIP+5, EAXantiguo. Fallo:2lecturas/0escrituras de destino. '
        'No se prueba aún retorno común/IRET ni COW/fallos/depuración/vidaútil. Total7424entradas lógicas nuevas, ámbitos separados, más5fixtures y1par adversarial. '
        'Errata de metadatos: campo antiguo accepted_tests_not_replayed era demasiado amplio;15consultas formales se repitieron accidentalmenteuna vez, sin replayCPU/PIT/OS. '
        'Ninguna admisión o integración; el coordinador86403 mantiene su cola original y espera al86Boxajeno.')
    append_once(ROOT/'INTERRUPTIONS.md','## v56: corrección del dominio real del marco #UD y muestreo de alias',
        'Compare64 alias: la primera prueba se detuvo en su primer caso porque la listaPC tenía3E3FCh en vezde3E3FBh. GPR/FLAGS/memoria ya coincidían; se derivan los cuatroPC de bytes reales,512casos aprobados. '
        'Try: un generador no encontró una plantilla con puntoycoma inexistente y falló antes de ejecutar. '
        'El primer dominio separabaESP/EBP y no incluía la entrada real#UD. No se presenta como certificado de ésta; se conservan sus2teoremas y256casos. '
        'La revisiónr2 une marco/scratch y fijaESP=EBP según prólogo residente, con nuevos teoremas y256casos. '
        'Último checkpoint válido incorpora ambos ámbitos y la limitación explícita antes de3F844/IRET. No procesosVM alterados por estas correcciones.')
    print('Alias, actual Try frame domain, metadata erratum and input scopes recorded',flush=True)

if __name__=='__main__':main()
