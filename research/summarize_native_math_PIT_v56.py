"""Lossless references plus descriptive PFN strata; no changed admission gates."""
from v56_common import *
from analyze_system_routes_v55 import describe
from collections import defaultdict


def main():
    source=OUT/'native-math-PIT-r2/native-math-PIT386-r1-analysis.json';r=read(source)
    cells=[{k:v for k,v in c.items()if k not in ['AB_contrasts','all_AA_BB_absolute_contrasts']}for c in r['cells']]
    for c in cells:
        for key in ['original_cycles','candidate_cycles']:c[key]={k:v for k,v in c[key].items()if k!='all_values'}
    groups=defaultdict(list)
    for c in r['contrasts']:
        if c['case']!=1 or c['pair']!=0:continue
        values=[v for v in r['all_samples']if(v['case'],v['n'],v['pair'],v['order'],v['group'])==(c['case'],c['n'],c['pair'],c['order'],c['group'])]
        assert len(values)==4 and len({v['seed']for v in values})==1
        seed=values[0]['seed'];groups[(c['n'],seed)].append(c['cycles'])
    strata=[dict(n=n,PTE_seed=hex(seed),PFN_class='below_VGA'if seed<0xa0000 else'VGA_reject'if seed<0x100000 else'high_valid'if seed<0x2000000 else'over_limit_reject',
        paired_savings=describe(values))for(n,seed),values in sorted(groups.items())]
    emit('native-math-PIT-r2/compact-summary.json',dict(source_sha256=sha(source),samples=len(r['all_samples']),CPU=r['CPU'],cells=cells,
        exploratory_posthoc_strata_not_new_gates=strata,raw_samples_and_controls_preserved=True,
        component_layout_and_path_cost_not_exact_whole_service_saving=True,actual_OS_PFN_mix_not_measured=True,
        no_system_patch_or_admission=True))
    lines=['# Componentes LEA y máscara PFN: medición v56','',
        '768muestras nuevas, Am386DX40/intérprete86Box, CPL0, paging desactivado, IRQ enmascaradas. ABBA/BAAB, A/A yB/B y criterios predeclarados intactos. No se repiten1152muestras v55 ni1536FLAGS v56.', '',
        '| Componente | N | Ahorro mediano ciclos | ICbootstrap95% | A/A+B/B p95 | Beneficio pasa |',
        '|---|---:|---:|---|---:|---|']
    for c in cells:lines.append(f"| {c['case_name']} | {c['n']} | {c['median_saving_cycles']:.6f} | {c['bootstrap95']} | {c['AA_BB_absolute_p95']:.6f} | {'Sí'if c['component_saving_gate_passed']else'No'} |")
    lines+=['','LEAcompacta:3bytes potenciales, pero ahorro0ciclos aN4096; no pasa beneficio y no se integra. La prueba nueva del auxiliar completo no cambia ese resultado de rendimiento.', '',
        'EliminarAND:6bytes potenciales, beneficio del componente positivo. El agregado mezcla cuatro entradas PFN. Desglose descriptivo posterior, sin cambiar criterios:','',
        '| N | PTE semilla | Clase | Contrastes AB | Mediana ciclos |',
        '|---:|---|---|---:|---:|']
    for v in strata:lines.append(f"| {v['n']} | {v['PTE_seed']} | {v['PFN_class']} | {v['paired_savings']['count']} | {v['paired_savings']['median']:.6f} |")
    lines+=['','El estrato alto válido ronda4ciclos; los otros rondan2. Son componentes con su disposición de código y caminos, no un coste exacto extrapolable al servicio completo. No se midió la mezcla dinámica de PFN de Windows ni ahorro integrado.', '',
        'El contraejemplo NMI del servicio completo conserva FLAGSresiduales87h frente83h. Continúan pendientes consumidores, fronteras de fallos/depuración, traducción y vidaútil. El beneficio PIT no concede admisión. Bytes realmente recuperados:0. No se modificaron kernel, KERNEL32, NTDLL, HAL ni ISO.', '',
        'Análisis completo y referencias de muestras, MAD/IQR/percentiles, reloj y controles: native-math-PIT386-r1-analysis.json. Resumen: compact-summary.json. Hardware386 físico no probado.']
    put(OUT/'native-math-PIT-r2/RESULTADOS-ES.md',('\n'.join(lines)+'\n').encode())
    print('Native-math PIT summary and exploratory PFN strata saved; original gates and all raw samples preserved',flush=True)


if __name__=='__main__':main()
