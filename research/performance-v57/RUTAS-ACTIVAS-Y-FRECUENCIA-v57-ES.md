# Rutas activas, procedencia y frecuencia — síntesis v57

Reutiliza el perfil aceptado `selected-route-steady386-r2` de v55. Los números son entradas observadas en ese perfil; no se suman exportación, cuerpo y retorno de una misma llamada. Las rutas residentes se vuelven a vincular con la captura v57, sin atribuirle las frecuencias de otra cohorte.

| Ruta o frontera | Entradas v55 | Procedencia / alcance |
|---|---:|---|
| ExInterlockedPopEntrySList | 32626 | Original NT4 UP body; initialization selects native body |
| SListPop-native-UP | 32626 | Original NT4 UP body; initialization selects native body |
| ExInterlockedPushEntrySList | 29823 | Original NT4 UP body; initialization selects native body |
| SListPush-native-UP | 29823 | Original NT4 UP body; initialization selects native body |
| ExInterlockedCompareExchange64 | 65356 | Original NT4 UP body; initialization selects native body |
| Compare64-native-UP | 65356 | Original NT4 UP body; initialization selects native body |
| ExInterlockedAddLargeInteger | 5892 | Original NT4 UP body; canonical export already enters body |
| AddLarge-CX8-redirect | 5892 | Original NT4 UP body; canonical export already enters body |
| PrepareWrite-adaptation | 218016 | Existing compatibility adaptation, not original NT4 Interlocked body |
| CPU-detector-adaptation | 25247 | Existing compatibility adaptation |
| CPU-compatible-adaptation | 12632 | Existing compatibility adaptation |
| InterlockedCompareExchange-available-bypassed-helper-entry | 0 | Available adaptation prefixes; selected scalar jumps bypass them |
| InterlockedDecrement-available-bypassed-helper-entry | 0 | Available adaptation prefixes; selected scalar jumps bypass them |
| InterlockedExchange-available-bypassed-helper-entry | 0 | Available adaptation prefixes; selected scalar jumps bypass them |
| InterlockedExchangeAdd-available-bypassed-helper-entry | 0 | Available adaptation prefixes; selected scalar jumps bypass them |
| InterlockedIncrement-available-bypassed-helper-entry | 0 | Available adaptation prefixes; selected scalar jumps bypass them |
| CAS-complete-fallback-gate | 1 | Existing compatibility adaptation; not the primary private service |
| CAS-complete-fallback-worker | 1 | Existing compatibility adaptation; not the primary private service |
| InterlockedCompareExchange | 954 | User API frontiers, not kernel body frontiers |
| InterlockedDecrement | 118 | User API frontiers, not kernel body frontiers |
| InterlockedExchange | 2 | User API frontiers, not kernel body frontiers |
| InterlockedExchangeAdd | 12 | User API frontiers, not kernel body frontiers |
| InterlockedIncrement | 172 | User API frontiers, not kernel body frontiers |
| IoAllocateMdl | 707 | Original NT4 services, ownership-sensitive memory consumers |
| IoFreeMdl | 707 | Original NT4 services, ownership-sensitive memory consumers |

Las entradas nativas Pop, Push, Compare64 y AddLarge coinciden con sus respectivas fronteras de exportación en este perfil. Esto corrobora la selección; contarlas dos veces inflaría la carga.

Los cinco prefijos de adaptación disponibles tienen cero entradas aquí; las exportaciones escalares residentes saltan al cuerpo posterior al prefijo. Por eso no se presupone un beneficio al optimizar instrucciones que esas rutas omiten.

El nuevo perfil v57 de PrepareWrite registra 201497 entradas: 200093 sin ámbito de fase, 640 durante FAT y 764 durante NTFS. Es otra cohorte; no se suma a las 218016 de v55.

La atomicidad de las rutas UP depende del protocolo original de interrupciones y propiedad. CLI no excluye NMI, DMA ni otros procesadores. Una secuencia equivalente aritméticamente no obtiene por ello un contrato MP.

[Catálogo verificable](active-route-origin-frequency-catalog.json) · [Rutas residentes v57](context-profile386-r1-fresh-route-binding-r2.json) · [Perfil v55](../performance-v55/active-frequency-ledger.json)
