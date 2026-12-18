from v57_common import *

def main():
    failure=OUT/'physical-alias-window/feasibility-UNKNOWN-full-reference-0xfa133-31.json'
    assert read(failure)['status']=='UNKNOWN'
    emit('physical-alias-full/inconclusive.json',dict(time_UTC=utcnow(),status='INCONCLUSIVE_PATH_FEASIBILITY_TIMEOUT',
        query_sha256=read(failure)['sha256'],record_sha256=sha(failure),location='reference FA133 after31 steps',
        no_full_function_proof_claimed=True,no_counterexample_or_unsat_inferred=True,
        recovery='Use shared unchanged-prefix structural correspondence and broaden changed-tail lemma; do not replay the timed-out monolithic query',
        no_resource_or_permission_limit_changed=True))
    s=(ROOT/'prove_PFN_physical_alias_v57.py').read_text()
    s=s.replace("'physical-alias-window/","'physical-alias-general/").replace("'PFN57-physical-alias-tail-","'PFN57-physical-alias-general-")
    begin=s.index('    pre=z3.And(');end=s.index('\n    s.condition=pre;',begin)
    s=s[:begin]+"    pre=z3.BoolVal(True) # Algebraic successful-access semantics; all addresses/FLAGS allowed, no CPU fault-validity claim"+s[end:]
    s=s.replace("'PhysicalAlias57'","'PhysicalAliasGeneral57'").replace("from formal_guard_v57 import prove","from formal_guard_v57 import prove")
    # A copied engine directs any new feasibility UNKNOWN into its own immutable namespace.
    engine=(ROOT/'symbolic_physical_alias_v57.py').read_text().replace("'physical-alias-window'","'physical-alias-general'").replace("'physical-alias-window/","'physical-alias-general/")
    put(ROOT/'symbolic_physical_alias_general_v57.py',engine.encode())
    s=s.replace('import symbolic_physical_alias_v57 as e','import symbolic_physical_alias_general_v57 as e')
    put(ROOT/'prove_PFN_physical_alias_general_v57.py',s.encode())
    emit('physical-alias-general/plan.json',dict(time_UTC=utcnow(),new_property='Remove all pointer range/alignment/FLAGS restrictions from tail algebraic successful-RAM relation; enables structural prefix composition without assuming aligned callers',
        all_initial_GPR_FLAGS_and_physical_RAM_arbitrary=True,stable_noninjective_page_translation=True,
        no_actual_CPU_POPFD_validity_or_fault_permission_or_self_modifying_instruction_certificate=True,
        old_scoped_lemma_retained_no_replay=True,source_parent_sha256=sha(ROOT/'prove_PFN_physical_alias_v57.py')))
    append_bytes(ROOT/'INTERRUPTIONS.md','## v57 full alias symbolic timeout 1810UTC',
        'Consulta monolítica de factibilidad FA133 agotó10s y produjoUNKNOWN;SMT y motivo preservados. No es falloCPU ni contraejemplo. Continúa por correspondencia estructural del prefijo común y lema general del tramo cambiado, sin repetir consulta ni aumentar límites. Checkpoint de pintura falló inicialmente al intentar publicar NEXT existente; no reescritura ocurrió; se corrigió con append_bytes y se conservó el checkpoint de132artefactos.')
    print('Monolithic UNKNOWN preserved; general tail composition method prepared without replay',flush=True)

if __name__=='__main__':main()
