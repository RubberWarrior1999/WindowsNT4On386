from v56_common import *

def append_once(path,marker,body):
    old=path.read_text(encoding='utf-8');
    if marker not in old:path.write_text(old+'\n\n'+marker+'\n'+body+'\n',encoding='utf-8')

def main():
    emit('PrepareWrite/attempt-history.json',dict(
        monolithic_injectivity='SAT domain; theorem UNKNOWN timeout30s, retained unchanged',
        replacement='15 bounded offset-pair proofs, all nonvacuous UNSAT violations',
        first_decoder='Stopped at unsupported TEST before any normal theorem; original retained',
        generator_immutable_publication_assertions='No existing published output overwritten; versioned continuations made',
        operational_error='A stale r2 driver was launched after generator failures; its15 accepted injectivity queries were unnecessarily replayed once before the same unsupported TEST. No CPU or Windows experiment replayed.',
        prevention='Check each dependent command exit code; reuse accepted pair proofs only after stored SHA and parsed simplified AST equality',
        byte_text_cache_check='Rejected SMT text hash mismatch from serialization; r4 checks exact stored hash and parsed AST instead, without a solver replay',
        path_count_fixture='Expected one fast path, found four. r5 proves all four without dropping cases or changing entry domain',
        indentation_error='r5 generator indentation fixed before solver or CPU test execution',
        final='Four normal theorems accepted;256 new byte-oracle cases passed',
        no_kernel_patch_or_admission=True))
    queue=read(OUT/'research-queue.json');queue.update(updated_UTC=utcnow(),new_independent_input_cases=5120,
        PrepareWrite_fast_normal='PrepareWrite/fast-normal-contract-r5.json',PrepareWrite_fast_byte_oracle='PrepareWrite/fast-independent-byte-oracle.json')
    for row in queue['tasks']:
        if row['id']=='C05':row['status']='SCALAR_POST_WORKERS_AND_PREPAREWRITE_SAME_PAGE_NORMAL_CLOSED_IN_DOMAINS'
        if row['id']=='C04':row['status']='FIVE_AND_SIX_FLAGS_LAWS_QUALIFIED_PIT_R2_QUEUED'
        if row['id']=='C06':row['status']='PREFERRED_R2_1536_NEW_PIT_SAMPLES_WAITING_SINGLE_COORDINATOR'
    mutable('research-queue.json',queue)
    append_once(ROOT/'CURRENT-STATE.md','## v56: PrepareWrite rápido residente, cuatro ramas normales',
        'Contrato r5: quince leyes de inyectividad por pares reutilizadas por hash/AST, cuatro caminos usuario/kernel × PFN bajo/alto. '
        'Ocho GPR, FLAGS definidas, retorno y248bytes declarados completos; búfer temporal128bytes, no MDL. '
        'Oráculo nuevo256casos: pila4KB, contexto4KB y metadatos PDE/PTE, DF inicial0/1. Total lógico nuevo5120entradas; cinco capturas artificiales adicionales separadas. '
        'Dominio: una página, ancho1..4, presente/escribible, permisos válidos, regiones disjuntas, IF0; no se certifican paging/fallos/COW/SEH/NMI/DMA/MP/vida útil/depuración. '
        'UNKNOWN y errores de instrumental conservados en PrepareWrite/attempt-history.json. Sin candidato admitido. Coordinador86403 sigue siendo único; consultar su estado antes de lanzar.')
    append_once(ROOT/'INTERRUPTIONS.md','## v56: incidencias de oráculos y cierre PrepareWrite',
        'La ROM de fallos conservó cuatro diferencias de palabra alta causadas por inicialización secuencial del banco: el oráculo r2 propaga exclusivamente sus estados esperados previos y pasa10casos sin repetirCPU. '
        'La primera captura artificial cruda falló con fixture reutilizado; diagnóstico y r2 con una instancia nueva por caso conservados,5casos aprobados. '
        'PrepareWrite tuvo UNKNOWN de inyectividad monolítica, TEST inicialmente no soportado, error de cardinalidad de caminos y un error de indentación previo a ejecutar. '
        'Se conserva un replay accidental de15consultas aceptadas del driver antiguo; no se repitieron pruebasCPU/Windows y las continuaciones reutilizan pruebas por hash/AST. '
        'No son rechazos de aprobación automática ni autorizan eludir restricciones. Último hito válido: contrato rápido r5 y oráculo256casos.')
    print('PrepareWrite state, negative history and queue updated',flush=True)

if __name__=='__main__':main()
