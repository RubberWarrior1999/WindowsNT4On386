# Mediciones de componentes FLAGS/PFN v56

1.536 muestras nuevas sobre el intérprete Am386DX-40 de86Box; CPL0, paging desactivado e IRQ enmascaradas. Se conservan las1.152muestras aceptadas v55 sin repetirlas. ABBA/BAAB, A/A yB/B, longitudes1.024/4.096 y criterios predeclarados intactos. No es una medición de Windows ni de un386 físico.

| Componente | N | Ahorro mediano (ciclos) | ICbootstrap95% | A/A+B/B p95 | Bytes recuperados | Beneficio pasa |
|---|---:|---:|---|---:|---:|---|
| PFN AND32 versus AND16 plus same CMP | 1024 | -1.997024 | [-1.997024, -1.997024] | 0.016369 | 1 | No |
| PFN AND32 versus AND16 plus same CMP | 4096 | -2.001116 | [-2.003162, -1.997024] | 0.008185 | 1 | No |
| Five low-FLAGS arithmetic component | 1024 | 2.979166 | [2.979166, 3.011904] | 0.016369 | 0 | Sí |
| Five low-FLAGS arithmetic component | 4096 | 2.999628 | [2.995535, 3.001674] | 0.008185 | 0 | Sí |
| PUSHFD/POPFD versus PUSHF/POPF | 1024 | -3.994047 | [-3.994047, -3.994047] | 0.016369 | -2 | No |
| PUSHFD/POPFD versus PUSHF/POPF | 4096 | -4.002232 | [-4.002232, -3.998139] | 0.008185 | -2 | No |
| Six arithmetic FLAGS via LAHF/SETO/ADD/SAHF | 1024 | -2.995535 | [-3.003720, -2.987351] | 0.032738 | -5 | No |
| Six arithmetic FLAGS via LAHF/SETO/ADD/SAHF | 4096 | -2.999628 | [-3.003720, -2.997581] | 0.008185 | -5 | No |

El signo negativo representa penalización. Sólo el componente de cinco FLAGS supera los criterios de beneficio. Los controles pequeños no convierten las variantes lentas en mejoras. MAD, IQR, percentiles y todas las muestras están en compact-summary.json y el análisis completo.

LAHF/SAHF no restaura IF ni OF y usaAH. Su ahorro de unos3ciclos no admite una sustitución en las cuatro ventanas nativas conCLI. La variante que conserva OF cuesta unos3ciclos y5bytes adicionales; PUSHF/POPF16 cuesta unos4ciclos y2bytes adicionales. AND16 recupera1byte del componente, pero pierde unos2ciclos y conserva sus obligaciones intermedias/NMI.

Ninguna variante se integra. No se inventa una frecuencia de sitios compatibles ni se extrapola un ahorro del sistema. El resultado positivo es un componente acotado; las diferencias de pila, fallos, interrupciones y depuración continúan abiertas.
