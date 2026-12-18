"""Hash-bound synthesis of accepted observations; no guest or test replay."""
from v57_common import *
import ast


def main():
    ledger_path=ROOT/'performance-v55/active-frequency-ledger.json'
    ledger=read(ledger_path); rows={r['target']:r for r in ledger['rows']}
    groups=[('SList Pop',[12,56],'Original NT4 UP body; initialization selects native body'),
        ('SList Push',[14,57],'Original NT4 UP body; initialization selects native body'),
        ('CompareExchange64',[4,58],'Original NT4 UP body; initialization selects native body'),
        ('AddLargeInteger',[1,59],'Original NT4 UP body; canonical export already enters body'),
        ('PrepareWrite',[62],'Existing compatibility adaptation, not original NT4 Interlocked body'),
        ('CPU detector',[60],'Existing compatibility adaptation'),
        ('CPU compatible',[61],'Existing compatibility adaptation'),
        ('Bypassed scalar prefixes',[70,71,72,73,74],'Available adaptation prefixes; selected scalar jumps bypass them'),
        ('Private CAS complete fallback',[63,64],'Existing compatibility adaptation; not the primary private service'),
        ('User Interlocked APIs',[86,87,88,89,90],'User API frontiers, not kernel body frontiers'),
        ('MDL allocator/free',[75,76],'Original NT4 services, ownership-sensitive memory consumers')]
    catalog=[]
    for name,ids,origin in groups:
        catalog.append(dict(name=name,origin=origin,frontiers=[{k:rows[i][k] for k in ['target','module','RVA','labels','kind','attempts','completed_no_abrt','abrt_outcomes','byte_mismatch','idle_attempts','idle_entries_per_guest_second']}for i in ids],
            counts_are_separate_frontiers_not_summed=True))
    binding=OUT/'context-profile386-r1-fresh-route-binding-r2.json'
    emit('active-route-origin-frequency-catalog.json',dict(time_UTC=utcnow(),
        source_cohort=ledger['cohort'],source_path=str(ledger_path.relative_to(ROOT)),source_sha256=sha(ledger_path),
        source_duration_phases_seconds=ledger['phases'],catalog=catalog,
        fresh_route_binding_path=binding.name,fresh_route_binding_sha256=sha(binding),
        fresh_binding_and_older_frequency_are_separate_cohorts=True,
        original_UP_selected_bodies_do_not_imply_MP_equivalence=True,
        CLI_masks_local_maskable_IRQ_not_NMI_other_CPU_or_DMA=True,
        historical_zero_counts_not_global_unreachability=True,
        phase0_unscoped_not_automatically_boot=True,
        entries_not_whole_API_cost_or_candidate_gain=True,
        normal_completed_observer_instructions_not_whole_function_completions=True,
        no_CPU_no_VM_no_new_integration=True))
    lines=['# Rutas activas, procedencia y frecuencia — síntesis v57','',
        'Reutiliza el perfil aceptado `selected-route-steady386-r2` de v55. Los números son entradas observadas en ese perfil; no se suman exportación, cuerpo y retorno de una misma llamada. Las rutas residentes se vuelven a vincular con la captura v57, sin atribuirle las frecuencias de otra cohorte.','',
        '| Ruta o frontera | Entradas v55 | Procedencia / alcance |','|---|---:|---|']
    for item in catalog:
        for row in item['frontiers']:
            lines.append('| '+row['labels']+' | '+str(row['attempts'])+' | '+item['origin']+' |')
    lines += ['',
        'Las entradas nativas Pop, Push, Compare64 y AddLarge coinciden con sus respectivas fronteras de exportación en este perfil. Esto corrobora la selección; contarlas dos veces inflaría la carga.',
        '',
        'Los cinco prefijos de adaptación disponibles tienen cero entradas aquí; las exportaciones escalares residentes saltan al cuerpo posterior al prefijo. Por eso no se presupone un beneficio al optimizar instrucciones que esas rutas omiten.',
        '',
        'El nuevo perfil v57 de PrepareWrite registra 201497 entradas: 200093 sin ámbito de fase, 640 durante FAT y 764 durante NTFS. Es otra cohorte; no se suma a las 218016 de v55.',
        '',
        'La atomicidad de las rutas UP depende del protocolo original de interrupciones y propiedad. CLI no excluye NMI, DMA ni otros procesadores. Una secuencia equivalente aritméticamente no obtiene por ello un contrato MP.',
        '',
        '[Catálogo verificable](active-route-origin-frequency-catalog.json) · [Rutas residentes v57](context-profile386-r1-fresh-route-binding-r2.json) · [Perfil v55](../performance-v55/active-frequency-ledger.json)',
        '']
    put(OUT/'RUTAS-ACTIVAS-Y-FRECUENCIA-v57-ES.md','\n'.join(lines).encode('utf-8'))
    before=OUT/'PFN-same-size-PIT/coordinator-before-log-path-fix.py'
    after=ROOT/'run_PFN_same_size_PIT_v57.py'
    old=before.read_text(); new=after.read_text()
    assert old.count("OUT/'AddLarge-pop-PIT'/(kind+")==2
    assert old.replace("OUT/'AddLarge-pop-PIT'/(kind+","OUT/'PFN-same-size-PIT'/(kind+")==new
    ast.parse(new)
    assert not(OUT/'PFN-same-size-PIT-resource-wait.json').exists()
    emit('PFN-same-size-PIT/coordinator-log-path-review.json',dict(time_UTC=utcnow(),
        before_sha256=sha(before),after_sha256=sha(after),only_change_two_own_log_parent_directories=True,
        reason='Prevent exclusive-create log collision with completed preceding AddLarge cohort',
        source_compiles_AST=True,no_guest_executed_no_plan_rom_body_or_criteria_changed=True,
        source_before_execution_preserved=True))
    print('Active-route catalog written; future coordinator two-path correction verified without guest execution')


if __name__=='__main__':main()
