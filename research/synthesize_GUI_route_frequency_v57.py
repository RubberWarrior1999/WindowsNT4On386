"""New analysis of a sealed accepted GUI cohort, without replaying its workload."""
from v57_common import *


def main():
    name='paint-regression386-r1';folder=OUT/name
    analysis=read(OUT/(name+'-analysis.json'));assert analysis['targeted_functional_regression_pass']
    plan=read(OUT/'paint-regression-execution-plan.json')
    targets_path=Path(plan['aggregate_targets']);targets=read(targets_path.with_suffix('.json'))['targets']
    by_id={r['id']:r for r in targets}
    lines=targets_path.read_text().splitlines();assert len(lines)==len(targets)
    for line in lines:
        pc,length,index,hexbytes=line.split();r=by_id[int(index)]
        assert int(pc,16)==r['pc']and hexbytes==r['bytes']and int(length)==len(bytes.fromhex(hexbytes))
    aggregate_path=folder/'route-aggregates.json';aggregate=read(aggregate_path)
    assert aggregate['overflow']==aggregate['negative_body']==0
    events_path=folder/'phase-and-init-events.jsonl'
    events=[json.loads(s)for s in events_path.read_text().splitlines()]
    hz=analysis['CPU']['hz'];assert hz==40000000 and analysis['CPU']['family']=='am386dx'
    phases=[]
    for phase in [32,33,34,35]:
        starts=[r for r in events if r['type']=='block_start'and r['id']==phase]
        ends=[r for r in events if r['type']=='block'and r['id']==phase]
        assert len(starts)==len(ends)==1
        start,end=starts[0],ends[0];duration=(end['end_tsc']-start['start_tsc'])/hz;assert duration>0
        phases.append(dict(phase=phase,scope='Own GUI cycle'+str(phase-32)if phase<35 else'Own DIB operations',
            model_cycles=end['end_tsc']-start['start_tsc'],model_seconds=duration,
            IRQ_deliveries=end['IRQ_deliveries'],faults_any_instruction=end['faults'],
            all_VM_threads_in_labelled_interval_not_only_target_thread=True))
    indices=[1,4,12,14,56,57,58,59,62,70,71,72,73,74,127,128,129,130,131,132,135,139,140,141,142,143,156,157,158,159,160,161,186,187,188,189]
    rows=[]
    for index in indices:
        definition=by_id[index];buckets=[r for r in aggregate['buckets']if r['target']==index]
        assert all(r['faults']==0 for r in buckets)
        for bucket in buckets:
            assert bucket['byte_mismatch']==(1 if index==135 and bucket['phase']==0 else 0)
        counts={str(phase):sum(r['attempts']for r in buckets if r['phase']==phase)for phase in [0,32,33,34,35]}
        rows.append(dict(target=index,labels=definition['labels'],kind=definition['kind'],pc=definition['pc'],
            entries_by_phase=counts,total_entries=sum(r['attempts']for r in buckets),
            GUI_cycles_entries=sum(counts[str(n)]for n in [32,33,34]),
            per_phase_entries_per_model_second={str(p['phase']):counts[str(p['phase'])]/p['model_seconds']for p in phases},
            byte_mismatches_by_phase={str(p):sum(r['byte_mismatch']for r in buckets if r['phase']==p)for p in [0,32,33,34,35]},
            zero_count_means_not_observed_here_not_unreachable=True))
    table={r['target']:r for r in rows}
    for export,body in [(1,59),(4,58),(12,56),(14,57)]:assert table[export]['entries_by_phase']==table[body]['entries_by_phase']
    for phase in [32,33,34,35]:assert table[62]['entries_by_phase'][str(phase)]==table[135]['entries_by_phase'][str(phase)]
    gui_entries=table[62]['GUI_cycles_entries'];assert gui_entries==9749
    gui_seconds=sum(p['model_seconds']for p in phases if p['phase']<35)
    references=[aggregate_path,events_path,OUT/(name+'-analysis.json'),OUT/'paint-regression-execution-plan.json',targets_path,targets_path.with_suffix('.json')]
    result=dict(time_UTC=utcnow(),cohort=name,source_sha256=sha(Path(__file__)),
        references=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p))for p in references],phases=phases,rows=rows,
        phases32_33_34_are_three_targeted_GUI_cycles=True,phase35_DIB=True,phase0_unscoped=True,
        phase0_not_boot_and_no_duration_inferred=True,all_VM_threads_during_labelled_intervals=True,
        PrepareWrite_GUI_entries=gui_entries,PrepareWrite_GUI_total_model_seconds=gui_seconds,
        PrepareWrite_GUI_entries_per_model_second=gui_entries/gui_seconds,
        raw_not_measured_gain_forecast=dict(assumption='All9749 entries eligible and warm complete-helper saving51cycles with no publication or selection cost',
            model_cycles=gui_entries*51,model_seconds=gui_entries*51/hz,fraction_of_three_GUI_intervals=gui_entries*51/hz/gui_seconds,
            not_an_upper_bound_or_actual_integrated_OS_speedup=True),
        AddLarge_entries_in_three_GUI_phases=table[1]['GUI_cycles_entries'],
        private_PFN_window_entries_in_three_GUI_phases=table[186]['GUI_cycles_entries'],
        PrepareWrite_phase0_entry_return_frontier_difference=table[62]['entries_by_phase']['0']-table[135]['entries_by_phase']['0'],
        phase0_steady_frontier_byte_mismatch_excluded_from_attempts=1,
        known_inherited_late_activation_entries=sum(r['attempts']for r in aggregate['buckets']if r['target']==136),
        known_inherited_late_activation_publications=sum(r['attempts']for r in aggregate['buckets']if r['target']==137),
        count_difference_consistent_with_known_self_restoring_hook_but_no_per_hit_mismatch_bytes_captured=True,
        no_byte_mismatches_in_scoped_GUI_DIB_rows=True,target_instruction_faults_zero_for_reported_rows=True,
        no_export_body_or_return_counts_summed=True,no_different_cohorts_summed=True,
        accepted_CPU_OS_workload_not_replayed=True,no_patch_or_admission=True)
    emit('GUI-active-route-frequency.json',result)
    lines=['# Frecuencia de rutas durante la regresión gráfica v57','',
        'Análisis nuevo de una cohorte cerrada y aceptada; no se volvió a ejecutar. Las fases 32–34 corresponden a tres ciclos propios de ventana/pintura/temporizador. Los conteos incluyen todos los hilos de la VM durante cada intervalo etiquetado. La fase 0 queda sin ámbito.','',
        '| Frontera | Ciclo 0 | Ciclo 1 | Ciclo 2 | DIB | Total de cohorte, incl. fase 0 |','|---|---:|---:|---:|---:|---:|']
    for index in [1,4,12,14,62,139,140,141,142,143,186]:
        r=table[index];counts=r['entries_by_phase']
        lines.append('| '+r['labels'][0]+' | '+' | '.join(str(counts[str(p)])for p in [32,33,34,35])+' | '+str(r['total_entries'])+' |')
    lines += ['',f'PrepareWrite: **{gui_entries} entradas en {gui_seconds:.9f} segundos del modelo** durante los tres ciclos, {gui_entries/gui_seconds:.3f} entradas por segundo. La frecuencia favorece cerrar sus contratos antes de invertir en ramas no observadas en estos intervalos.',
        '',
        'AddLarge y la ventana PFN privada no registraron entradas durante los tres ciclos; sí tienen actividad fuera de esas fases. No se afirma que sean inútiles para otras cargas. La ventana PFN tiene una entrada durante el DIB. Las cinco entradas de prefijo omitidas siguen en cero; los cuerpos escalares seleccionados se muestran por separado.',
        '',
        'Los conteos de exportación y cuerpo coinciden para las cuatro rutas nativas. No se suman entre sí. En fase 0, el filtro de la frontera estable de PrepareWrite excluyó una instrucción por bytes distintos; las entradas superan en uno los matches de esa frontera. Es consistente con el gancho heredado que se restaura al activarse, pero no hay bytes por evento de mismatch para identificarlo de forma concluyente. No hay mismatches en las fases gráficas/DIB. No se presenta el contador como certificado de finalización de todas las llamadas.',
        '',
        'El cálculo 9749 × 51 = 497199 ciclos es sólo una previsión condicionada por elegibilidad, caché y costes de despliegue; no es una mejora medida de Windows ni un límite superior garantizado.',
        '',
        '[Datos, tasas por fase y hashes](GUI-active-route-frequency.json) · [Regresión funcional aceptada](paint-regression386-r1-analysis.json)','']
    put(OUT/'FRECUENCIA-GRAFICA-v57-ES.md','\n'.join(lines).encode('utf-8'))
    print('Sealed GUI frequency synthesis:',gui_entries,'PrepareWrite entries in',gui_seconds,'model seconds; no workload replay',flush=True)


if __name__=='__main__':main()
