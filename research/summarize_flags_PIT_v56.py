from v56_common import *

def main():
    path=OUT/'FLAGS-PIT-r2/FLAGS-PIT386-r1-analysis.json';d=read(path);plan=read(OUT/'FLAGS-PIT-r2/predeclared.json')
    assert d['passed_integrity']and len(d['all_samples'])==1536
    cells=[]
    for c in d['cells']:
        row={k:c[k]for k in ['case','case_name','n','median_saving_cycles','bootstrap95','AA_BB_absolute_p95','gates','component_saving_gate_passed','penalty_cycles']}
        for group in ['original_cycles','candidate_cycles']:row[group]={k:v for k,v in c[group].items()if k!='all_values'}
        functions=plan['functions'][2*c['case']:2*c['case']+2];sizes=[len(bytes.fromhex(f['bytes']))for f in functions]
        row.update(component_bytes=sizes,component_bytes_recovered=sizes[0]-sizes[1]);cells.append(row)
    output=dict(source_sha256=sha(path),plan_sha256=sha(OUT/'FLAGS-PIT-r2/predeclared.json'),CPU=d['CPU'],samples=1536,
        cells=cells,clock_checks=len(d['clock_checks']),maximum_clock_edge_difference_cycles=max(c['error']for c in d['clock_checks']),
        all_negative_and_quantized_samples_retained=True,no_change_to_predeclared_gates=True,
        actual_native_CLI_windows_not_replaceable_by_low_flags_component=True,
        low_flags_component_requires_AH_dead_OF_not_promised_and_no_control_flag_restoration=True,
        same_normal_endpoint_does_not_close_stack_residual_interrupt_fault_debug_consumers=True,
        new_system_candidates_admitted=0,integrated_saving_not_measured=True,physical_386_not_tested=True)
    emit('FLAGS-PIT-r2/compact-summary.json',output)
    lines=['# Mediciones de componentes FLAGS/PFN v56','',
        '1.536 muestras nuevas sobre el intérprete Am386DX-40 de86Box; CPL0, paging desactivado e IRQ enmascaradas. Se conservan las1.152muestras aceptadas v55 sin repetirlas. ABBA/BAAB, A/A yB/B, longitudes1.024/4.096 y criterios predeclarados intactos. No es una medición de Windows ni de un386 físico.','',
        '| Componente | N | Ahorro mediano (ciclos) | ICbootstrap95% | A/A+B/B p95 | Bytes recuperados | Beneficio pasa |',
        '|---|---:|---:|---|---:|---:|---|']
    for c in cells:lines.append(f"| {c['case_name']} | {c['n']} | {c['median_saving_cycles']:.6f} | [{c['bootstrap95'][0]:.6f}, {c['bootstrap95'][1]:.6f}] | {c['AA_BB_absolute_p95']:.6f} | {c['component_bytes_recovered']} | {'Sí'if c['component_saving_gate_passed']else'No'} |")
    lines+=['','El signo negativo representa penalización. Sólo el componente de cinco FLAGS supera los criterios de beneficio. Los controles pequeños no convierten las variantes lentas en mejoras. MAD, IQR, percentiles y todas las muestras están en compact-summary.json y el análisis completo.','',
        'LAHF/SAHF no restaura IF ni OF y usaAH. Su ahorro de unos3ciclos no admite una sustitución en las cuatro ventanas nativas conCLI. La variante que conserva OF cuesta unos3ciclos y5bytes adicionales; PUSHF/POPF16 cuesta unos4ciclos y2bytes adicionales. AND16 recupera1byte del componente, pero pierde unos2ciclos y conserva sus obligaciones intermedias/NMI.','',
        'Ninguna variante se integra. No se inventa una frecuencia de sitios compatibles ni se extrapola un ahorro del sistema. El resultado positivo es un componente acotado; las diferencias de pila, fallos, interrupciones y depuración continúan abiertas.','']
    put(OUT/'FLAGS-PIT-r2/RESULTADOS-ES.md','\n'.join(lines).encode())
    print('Compact PIT summary:8 cells,1536samples; gates unchanged; only five-FLAGS component positive; no OS admission',flush=True)

if __name__=='__main__':main()
