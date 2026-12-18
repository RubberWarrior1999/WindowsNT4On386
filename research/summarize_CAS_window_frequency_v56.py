"""Explicit zero counts and selected branch cohort, no dynamic-state invention."""
from v56_common import *


def main():
    r=read(OUT/'CAS-window386-r1-analysis.json');assert r['functional_pass']
    targets=read(OUT/'CAS-window-targets.json')['targets'];assert len(targets)==190
    rows=r['all_phase_PC_CPL_rows'];bykey={(v['phase'],v['target'],v['cpl']):v for v in rows}
    table=[]
    for phase in[0,27,28]:
        for t in targets:
            if t['id']<186:continue
            v=bykey.get((phase,t['id'],0))
            table.append(dict(phase=phase,target=t['id'],RVA=hex(t['RVA']),label=t['labels'][0],
                attempts=0 if v is None else v['attempts'],source_attested=0 if v is None else v['source_attested_attempts'],
                byte_mismatch=0 if v is None else v['byte_mismatch'],no_hit_bucket_explicit_zero=v is None))
    for phase in[27,28]:
        observed={x['RVA']:x for x in table if x['phase']==phase}
        for pc in['0xfa17e','0xfa184','0xfa18a']:assert observed[pc]['source_attested']==512
        assert observed['0xfa198']['attempts']==observed['0xf2c6b']['attempts']==0
        for v in rows:
            if v['phase']==phase:assert v['byte_mismatch']==v['faults']==0
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    assert p.get_data(0xfa190,2)==bytes.fromhex('720e')
    pfn_path=dict(comparison='unsigned (aligned_PFN-0x100000)<0x1f00000',
        branch_RVA='0xfa190',taken_target='0xfa1a0',untaken_path_enters_low_CMP='0xfa198',
        successful_guard_semantic_PFN_interval='[0x100000,0x2000000)',
        inference='Observed512 high comparisons,512 commits and0 low comparisons in each owned-call phase, consistent with the high-valid normal path',
        not_a_captured_per_hit_PTE_value_or_physical_page_identity=True,
        phase_counters_include_any_background_threads=True,
        zero_not_unreachable_in_other_cohorts=True)
    emit('CAS-window-direct-frequency-summary.json',dict(source_sha256=sha(OUT/'CAS-window386-r1-analysis.json'),
        target_binding_sha256=sha(OUT/'CAS-window-targets.json'),window_rows=table,high_valid_path=pfn_path,
        owned_explicit_calls=1024,owned_match_calls=512,owned_mismatch_calls=512,
        all_functional_checks_pass=True,canonical_reference_code_only=True,
        PIT_component_high_valid_stratum_about4cycles_not_whole_service_saving=True,
        no_whole_service_or_integrated_cost_coefficient_assumed=True,
        no_counter_sum_entry_body_return_as_calls=True,no_admission=True))
    lines=['# Frecuencia directa de las ventanas CAS y LEA','',
        'Referencia sin candidato,1024llamadas privadas:512coincidencias(fase27),512mismatches(fase28). Todas las comprobaciones funcionales pasan. Kernel/bytes de cada hit atestiguados; fallos y mismatches de bytes0 en ambas fases.','',
        '| Ventana | Fase0:arranque/fondo | Fase27 | Fase28 |','|---|---:|---:|---:|']
    for target in range(186,191):
        v=[x for x in table if x['target']==target]
        lines.append('| '+v[0]['label']+' | '+' | '.join(str(x['source_attested'])for x in v)+' |')
    lines+=['','Las tres ventanas PFN son recorridas512veces porfase; no se suman como1536llamadas. La comparación baja tiene0hits en todoesteperfil, mientrasLEA se observa201365veces durantefase0 y0enlasfases privadas. EsaLEAfrecuente no mejora ciclos enPIT.','',
        'TrasAND, SUB100000h/CMP1F00000h yJB haciaFA1A0 distinguen el camino alto válido. Los conteos512comparaciones/512commits/0comparacionesbajas porfase concuerdan conPFN en[100000h,2000000h). No se capturó un PTE o PFN físico porhit y no se extiende esa distribución aotrascargas.','',
        'El componentePITalto válido ronda4ciclos, frente~2delosotrosestratos. La coincidencia de clase conecta dos capas de evidencia; no convierte el componente en una medida de ahorro de toda la función. Los layouts, guardas, interrupciones y consumidores siguen pendientes, incluido el negativoNMI.','',
        'Fasesguest27/28:0.015/0.0s conrelojgrueso; no constituyen mediciónAB, tasauniversal ni ahorro integrado. La ausencia de buckets para los sitios instrumentados se registra explícitamente como0; el observador no desbordó. VerJSON/análisiscompleto paraCPL, fasesyhashes.']
    put(OUT/'CAS-WINDOW-FRECUENCIA-ES.md',('\n'.join(lines)+'\n').encode())
    print('Direct windows summary:1024 owned CAS pass; mask1024, low-CMP0, LEA201365 inphase0; conditional high-valid cohort, no integrated cost extrapolation',flush=True)


if __name__=='__main__':main()
