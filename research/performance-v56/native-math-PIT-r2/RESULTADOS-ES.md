# Componentes LEA y máscara PFN: medición v56

768muestras nuevas, Am386DX40/intérprete86Box, CPL0, paging desactivado, IRQ enmascaradas. ABBA/BAAB, A/A yB/B y criterios predeclarados intactos. No se repiten1152muestras v55 ni1536FLAGS v56.

| Componente | N | Ahorro mediano ciclos | ICbootstrap95% | A/A+B/B p95 | Beneficio pasa |
|---|---:|---:|---|---:|---|
| PrepareWrite context-base LEA reuse | 1024 | -0.016369 | [-0.01636904512471915, -0.01636904512471915] | 0.016369 | No |
| PrepareWrite context-base LEA reuse | 4096 | 0.000000 | [0.0, 0.0] | 0.004092 | No |
| Private fast CAS redundant PFN register mask | 1024 | 2.013393 | [1.9970235052154663, 3.003719780385559] | 0.032738 | Sí |
| Private fast CAS redundant PFN register mask | 4096 | 2.005208 | [2.001115766496639, 3.0016736497449727] | 0.004092 | Sí |

LEAcompacta:3bytes potenciales, pero ahorro0ciclos aN4096; no pasa beneficio y no se integra. La prueba nueva del auxiliar completo no cambia ese resultado de rendimiento.

EliminarAND:6bytes potenciales, beneficio del componente positivo. El agregado mezcla cuatro entradas PFN. Desglose descriptivo posterior, sin cambiar criterios:

| N | PTE semilla | Clase | Contrastes AB | Mediana ciclos |
|---:|---|---|---:|---:|
| 1024 | 0x9f007 | below_VGA | 4 | 1.997024 |
| 1024 | 0xa0007 | VGA_reject | 4 | 1.997024 |
| 1024 | 0x100007 | high_valid | 4 | 3.994047 |
| 1024 | 0x2000007 | over_limit_reject | 4 | 2.013393 |
| 4096 | 0x9f007 | below_VGA | 4 | 2.003162 |
| 4096 | 0xa0007 | VGA_reject | 4 | 2.003162 |
| 4096 | 0x100007 | high_valid | 4 | 4.002232 |
| 4096 | 0x2000007 | over_limit_reject | 4 | 2.001116 |

El estrato alto válido ronda4ciclos; los otros rondan2. Son componentes con su disposición de código y caminos, no un coste exacto extrapolable al servicio completo. No se midió la mezcla dinámica de PFN de Windows ni ahorro integrado.

El contraejemplo NMI del servicio completo conserva FLAGSresiduales87h frente83h. Continúan pendientes consumidores, fronteras de fallos/depuración, traducción y vidaútil. El beneficio PIT no concede admisión. Bytes realmente recuperados:0. No se modificaron kernel, KERNEL32, NTDLL, HAL ni ISO.

Análisis completo y referencias de muestras, MAD/IQR/percentiles, reloj y controles: native-math-PIT386-r1-analysis.json. Resumen: compact-summary.json. Hardware386 físico no probado.
