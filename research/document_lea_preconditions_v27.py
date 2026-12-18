"""Bilingual report of the actual 14-site follow-up, without partial-path approvals."""
from prefix_model_v26 import *
import csv
D=ROOT/'prefix-v26/lea32-preconditions'
def main():
 data=json.loads((D/'audit.json').read_text());test=json.loads((D/'regressions.json').read_text());assert test['passed'];sites=data['sites'];rooted=[r for r in sites if r['rooted_code_identity']];assert len(sites)==14 and len(rooted)==5
 qualified=[(s,a) for s in sites for a in s['alternatives'] if a.get('all_known_CFG_paths_proved')];assert not qualified
 timings=json.loads((ROOT/'prefix-v26/bench-costs/results.json').read_text())['results'];timings=[r for r in timings if r['case']=='67-lea-bx-di'];assert len(timings)==4
 rows=[]
 for s in sites:rows.append(dict(path=s['path'],file_offset=hex(s['file_offset']),segment=s.get('segment',''),segment_offset=hex(s.get('segment_offset',0)),old=s['old'],asm=s['old_asm'],destination_bits=s['destination_bits'],rooted_code=s['rooted_code_identity'],exact_alternatives=len(s['alternatives']),known_paths=s.get('path_count',0),dominators=' '.join(hex(n) for n in s.get('dominators_in_known_CFG',[])),approved=False,installed=False))
 with (D/'sites.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 listing='\n'.join(f"{r['path']} file+{r['file_offset']:#x}: {r['old_asm']}; known-code={r['rooted_code_identity']}; exact alternatives={len(r['alternatives'])}" for r in sites)
 timing='\n'.join(f"{r['cpu']}: {r['emulated_cycles_saved_per_operation']:.4f}" for r in timings)
 en=f'''NT4: LEA32 ADDRESS-PREFIX PRECONDITIONS, ADDITIONAL AUDIT

RESULT
14 raw sites: 13 write 32 bits, one writes 16 bits. Five KRNL386.EXE sites
are rooted in the conservative NE entry/internal-relocation CFG. Nine raw
matches do not have established executable-code identity. {data['counts']['alternatives']}
same-size alternatives were generated, including native16 register combinations
that require correlations rather than literal source-register matching.
No alternative was proved on all modeled incoming paths at a confirmed code
site. Zero sites were approved/installed; zero prefixes/bytes/trampolines were
removed. All ISO and CPU paths remain unchanged by this additional audit.

ADDRESS-DIRECTION CLASSIFICATION
The 11 NE matches use a default16 segment in this decode and 67 selects a
32-bit EA; removing it would REDUCE the EA to 16 bits. The two PE matches
use default32 with a 16-bit EA and would widen it. The DOS match is default16
with a 16-bit destination. These directions were analyzed separately. All five
rooted code matches belong to the inverse NE direction, not the PE direction.
Loaded descriptor modes are still a separate gate; file defaults alone do not
certify a runtime D bit.

MINIMAL CONDITION
For the same affine low16 terms, the necessary AND sufficient condition is:
 unsigned32(X + Y + displacement) <= FFFFh
where arithmetic inside unsigned32 wraps modulo 2^32. The condition constrains
the complete computed EA, not each input high half separately. Z3 proved this
equivalence for eight positive/negative displacements and checked satisfiability.
Nonzero high halves can cancel: FFFF0000h + 10000h gives zero modulo 2^32.
Conversely, zero high halves do not prevent FFFFh+1 from exceeding FFFFh.
With different native register combinations, their exact correlation condition
also matters. Every alternative stores its exact destination-equality SMT
formula; satisfiability alone is never treated as evidence that code enforces it.

ACTUAL FIVE CODE SITES (FILE OFFSETS)
468A: LEA EAX,[ESI+ECX*8-8], six bytes. Native16 addressing cannot encode an
index scale of eight, and no same-size permitted native16 EA was generated.
4FEB: LEA ECX,[EBX+2FFFh], eight bytes. The corresponding native16 EA is shorter;
there is no same-size native form here without extra padding/instructions.
6A4A: LEA EDX,[EBX+1Fh], five bytes. Even the bounded direct-entry model permits
EBX=FFFDh on the non-JB path: the 32-bit sum is 1001Ch, not 001Ch. An earlier
comparison cannot be assumed across a potential entry at the branch itself.
705D: LEA EAX,[EDI-4], five bytes. The preceding REPNE SCASD is an unsupported
restart/update boundary. EDI is conservatively arbitrary afterward; the
observed ZF path does not bound its complete 32-bit value. No invented bound.
EDFB: LEA EDI,[ESI+20h], five bytes. ESI is loaded from a DWORD argument at
[BP+8]. A model value 200C0h makes the complete result 200E0h, which native16
addressing would truncate. A caller-wide bound was not established.
The segment also contains 11 unresolved computed jumps. Known-CFG dominators
and bounded paths are saved, but do not certify arbitrary indirect entries or
the loaded NE descriptor D bit. These are independent release blockers.

METHOD AND LIMITATIONS
NE roots include entry-table records, CS:IP and potential internal relocation
targets. Direct branches/calls add edges and conservative entry roots. Calls,
unsupported instructions and backedges introduce arbitrary state, not favorable
ABI or range assumptions. Backward exploration is limited to 24 instructions
and 64 paths; exceeding the bound prevents approval. Dominators are computed
over the known CFG from all roots; unresolved indirect edges remain explicit.
Conditions are derived from actual CMP/Jcc predicates, constants, masking,
MOVZX/MOVSX and partial-write semantics when supported. Full GPR/defined flag
equality is checked at the changed instruction, whose size/address is preserved;
preceding instructions/branches remain byte-original. Original data accesses
before a candidate remain unchanged. Raw DOS/NE/PE decoding is not promoted
to executable code merely because a value proof exists. No live WOW/VDM
frequency profile was collected for these 14 legacy/raw matches.

PERMANENT REGRESSIONS AND MEMORY EXTENSION
{len(test['cases'])} positive/negative contexts test MOVZX, MOVSX, AND FFFFh,
AND 7FFFh, XOR+partial MOV, SHR17, sign extension, negative displacements and
nonzero-high-half correlations. Original CMP/JA paths test a sufficient bound
on the fallthrough path and a counterexample on the taken path. This does not
permit approval if both paths can enter the target. Partial writes preserve
unknown high halves unless a real predecessor clears them.
MOV, MOVZX, MOVSX, byte MOV and LOCK INC prototypes also pass under appropriate
predecessor-derived address conditions, with exact memory width/order/segment/
atomicity comparisons. A DS/SS-changing variant is rejected despite equal
numeric offsets. The earlier 96-case private ROM supplies protected-mode COW,
#PF and debug comparisons for representative 67 memory forms. Segment-limit
fidelity gaps in 86Box/QEMU and real/v86/REP coverage remain explicitly
uncertified. No memory-site integration follows from these prototypes.

PER-CPU COST
Exact bytes in the existing LEA32 archetype:
 67 8D 01 (LEA EAX,[BX+DI]) -> 8D 04 3B (LEA EAX,[EBX+EDI]).
The common timed setup supplies EBX=2000h and EDI=3000h, so the range condition
is actually satisfied. Measured emulated cycles saved per operation:
{timing}
Four independent profiles, PIT distributions and exact ROM checksums are in
../bench-costs/. This is a prototype cost, not a measured NT4 site speedup or
physical-hardware timing. The default16 inverse forms have not been individually
timed as installable code, because no actual eligible site was found. Thus
every original production CPU profile is retained; no per-operation selector.

SITE LIST
{listing}

EVIDENCE
audit.json: entries, relocations, known CFG dominators, path instructions,
branch conditions, exact SMT preconditions and counterexamples.
regressions.json: eight exact minimal-condition proofs, satisfiability,
17 positive/negative contexts and two original CMP/JA branch checks.
sites.csv: location/bytes/code-identity summary. All tests were invisible.
'''
 es=f'''NT4: PRECONDICIONES PARA QUITAR 67 EN LEA DE 32 BITS

RESULTADO
Se revisaron las 14 coincidencias: 13 escriben resultados de 32 bits y una
escribe 16 bits. Cinco sitios de KRNL386.EXE estan respaldados por el CFG
conservador de entradas/fixups NE. En las otras nueve coincidencias no quedo
establecida la identidad de codigo ejecutable. Se generaron
{data['counts']['alternatives']} alternativas del mismo tamano, incluidas formas
de direccionamiento de 16 bits con registros diferentes que requeririan
correlaciones reales. Ninguna alternativa quedo demostrada para todos los
caminos modelados de un sitio confirmado. Se aprobaron e instalaron cero.
No se quitaron prefijos, bytes ni trampolines; las ISO y perfiles originales
permanecen intactos en esta ampliacion.

CLASIFICACION DE LA DIRECCION
Las once coincidencias NE se decodifican con modo predeterminado de 16 bits:
67 selecciona una direccion de 32 bits y quitarlo la REDUCIRIA a 16 bits.
Las dos coincidencias PE tienen modo predeterminado de 32 bits y direccion
de 16 bits: quitar 67 la ampliaria. El sitio DOS usa modo predeterminado de
16 bits y destino de 16 bits. Se analizaron ambas direcciones por separado.
Los cinco sitios respaldados como codigo pertenecen a la direccion inversa
NE, no a la PE. El bit D realmente cargado sigue siendo un requisito propio;
no queda certificado solo por el formato de archivo.

CONDICION MINIMA
Para terminos afines congruentes en sus 16 bits bajos, Z3 demostro que la
condicion necesaria Y suficiente es:
 unsigned32(X + Y + desplazamiento) <= FFFFh
La suma se calcula modulo 2^32. La condicion limita el resultado completo,
no exige ceros individuales en los bits altos. Por ejemplo, FFFF0000h+10000h
da cero modulo 2^32 y puede ser valido aunque ambos operandos tengan bits
altos. En cambio FFFFh+1 no cabe, aunque ambas partes altas sean cero.
La propiedad se probo con ocho desplazamientos positivos/negativos y con
precondiciones satisfacibles. Si cambian los registros de la forma nativa,
tambien hay que probar sus correlaciones. Cada alternativa guarda su formula
SMT exacta; que tenga soluciones no significa que el programa la garantice.

LOS CINCO SITIOS DE CODIGO, POR DESPLAZAMIENTO DE ARCHIVO
468A: LEA EAX,[ESI+ECX*8-8], seis bytes. El direccionamiento nativo de 16 bits
no permite escala ocho; no se genero una alternativa permitida del mismo
tamano para esta instruccion.
4FEB: LEA ECX,[EBX+2FFFh], ocho bytes. La forma correspondiente nativa es mas
corta; no llena ocho bytes sin relleno u otras instrucciones. No se uso NOP.
6A4A: LEA EDX,[EBX+1Fh], cinco bytes. El camino que no toma JB todavia admite
EBX=FFFDh: el resultado completo es 1001Ch, frente a 001Ch truncado. Una
comparacion anterior no puede darse por dominante cuando la propia rama
figura como posible entrada independiente.
705D: LEA EAX,[EDI-4], cinco bytes. REPNE SCASD es una frontera de actualizacion
y reanudacion no modelada. Se trata EDI como arbitrario despues; la condicion
de ZF observada no limita su valor completo. No se invento un rango.
EDFB: LEA EDI,[ESI+20h], cinco bytes. ESI procede de un argumento DWORD en
[BP+8]. El modelo admite 200C0h y da 200E0h, que se perderia al truncar la
direccion. No se establecio un limite valido para todos los llamadores.
El segmento tiene ademas once saltos calculados sin resolver. Se guardan los
dominadores del CFG conocido, pero no se presentan como prueba de todas las
entradas indirectas ni del bit D del descriptor NE cargado. Esos requisitos
impiden aprobar un parche, incluso si algunos caminos particulares coincidieran.

METODO Y LIMITES
Se analizaron tabla de entradas NE, CS:IP, posibles destinos de reubicaciones
internas y ramas/llamadas directas. Las llamadas, instrucciones no modeladas
y vueltas de bucle introducen un estado arbitrario. No se supusieron contratos
de rango del llamador. La exploracion retrocede hasta 24 instrucciones y 64
caminos; superar ese limite impide aprobar. Los dominadores abarcan todas las
raices conocidas y sus aristas; las entradas indirectas no resueltas se dejan
como requisito independiente.
Se aprovechan constantes, mascaras, MOVZX/MOVSX, escrituras parciales y
predicados CMP/Jcc cuando el codigo los proporciona. Se comparan registros
completos y banderas definidas en la instruccion cambiada; tamanos y direcciones
de esa instruccion se conservan. Los predecesores, ramas y sus accesos a memoria
siguen siendo los originales. El desensamblado bruto de datos o bloques de
modo incierto no basta. No se midio frecuencia de uso WOW/VDM de estos 14 sitios.

REGRESIONES Y EXTENSION A MEMORIA
Pasaron {len(test['cases'])} contextos positivos/negativos con MOVZX, MOVSX,
AND FFFFh, AND 7FFFh, XOR seguido de escritura parcial, SHR17, extension de
signo, desplazamientos negativos y correlaciones de partes altas no nulas.
Se comprobaron dos caminos CMP/JA: el limite suficiente de la continuacion y
un contraejemplo de la rama tomada. No se aprueba si ambos pueden llegar al
sitio. Una escritura parcial no pone a cero bits altos desconocidos.
Los prototipos MOV, MOVZX, MOVSX, MOV de byte y LOCK INC tambien requieren
condiciones de direccion justificadas por sus predecesores. Se comparan anchura,
orden, segmento y atomicidad. Se rechazo una variante DS/SS distinta aun con
desplazamientos numericos iguales. Las ROM anteriores aportan 96 casos de
memoria protegida con COW, #PF y depuracion para formas representativas.
Las limitaciones de fidelidad de #SS en los emuladores y de cobertura de modo
real/v86/REP permanecen explicitas. No se instalo ningun prototipo de memoria.

COSTE POR CPU
El catalogo previo mide esta forma de LEA con destino de 32 bits:
 67 8D 01 -> 8D 04 3B, EAX,[BX+DI] -> EAX,[EBX+EDI].
La preparacion comun usa EBX=2000h y EDI=3000h: la condicion de rango se cumple.
Ciclos emulados ahorrados por operacion:
{timing}
Son medidas PIT independientes de los cuatro perfiles de 86Box, con sus
distribuciones y ROM exacta en ../bench-costs/. No son ganancia de un sitio
real de NT4 ni tiempos de silicio fisico. Las formas inversas de 16 bits no
se presentaron como codigo integrable medido: no aparecio un sitio elegible.
Por ello se conserva cada perfil de produccion original y no se agrega un
selector por operacion.

UBICACIONES
{listing}

EVIDENCIAS
audit.json conserva entradas, reubicaciones, dominadores del CFG conocido,
predecesores, condiciones de ramas, formulas y contraejemplos.
regressions.json guarda ocho pruebas de condicion minima, satisfacibilidad,
17 contextos de regresion y los dos caminos CMP/JA.
sites.csv resume ubicaciones, bytes y decisiones. Las pruebas fueron invisibles.
'''
 (D/'REPORT-EN.txt').write_text(en,encoding='utf-8');(D/'INFORME-ES.txt').write_text(es,encoding='utf-8')
 (D/'summary.json').write_text(json.dumps(dict(passed=True,scope='Bounded known-CFG audit, no unresolved entry assumptions',sites=14,destination32=13,rooted_code_sites=5,raw_code_unestablished=9,alternatives=data['counts']['alternatives'],all_known_path_qualified=0,approved=0,installed=0,bytes_recovered=0,prefixes_removed=0,regression_contexts=len(test['cases']),exact_condition_proofs=8,branch_paths=2,unchanged_ISOs=True,original_CPU_profiles_retained=True),indent=2)+'\n');print('LEA32 audit documented, zero candidates promoted',flush=True)
if __name__=='__main__':main()
