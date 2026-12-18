"""Resume saved 25 SMT results, then check unchanged-prefix byte/CFG correspondence.

No saved accepted query is solved again. The monolithic UNKNOWN is retained.
"""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM

def main():
    folder=OUT/'physical-alias-general';inventory=read(folder/'path-inventory.json')
    assert inventory['reference_paths']==inventory['candidate_paths']==5
    proved=[];infeasible=[];pending=[]
    for i in range(5):
        for j in range(5):
            p=folder/('PFN57-physical-alias-general-'+str(i)+'-'+str(j)+'.json');q=read(p)
            for key in ['entry_domain','violation']:
                if key in q:assert sha(Path(q[key]['path']))==q[key]['sha256']
            row=dict(reference_path=i,candidate_path=j,proof=str(p.relative_to(ROOT)),sha256=sha(p),status=q['status'])
            (proved if q['accepted']else infeasible if q['status']=='REJECTED_UNSAT_DOMAIN'else pending).append(row)
    assert len(proved)==5 and len(infeasible)==20 and not pending
    emit('physical-alias-general/summary.json',dict(time_UTC=utcnow(),proven=proved,infeasible=infeasible,pending=pending,
        all25saved_query_records_hash_verified_no_theorem_replay=True,
        normal_tail_relation_closed_in_successful_access_model=True,
        all_initial_GPR_FLAGS_and_addresses_arbitrary_no_alignment_or_pointer_range_assumptions=True,
        extensional_physical_byte_RAM_arbitrary_stable_noninjective_page_map=True,
        actual_CPU_POPFD_validity_faults_permissions_debug_NMI_and_instruction_fetch_not_certified=True,
        resume_reason='All25 proofs completed before witness-path publication assertion; cached query text contains complete formulas; no rerun after SMT serialization hash mismatch',
        no_architectural_admission=True))
    manifest=read(ROOT/'performance-v56/fast-PFN/candidate-manifest.json')
    original=(ROOT/'performance-v56/fast-PFN/original-service.bin').read_bytes()
    candidate=(ROOT/'performance-v56/fast-PFN/candidate-service.bin').read_bytes()
    assert hashlib.sha256(original).hexdigest()==manifest['original_SHA256']
    assert hashlib.sha256(candidate).hexdigest()==manifest['candidate_SHA256']
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;start=0xfa080;cut=0xfa17e
    left={i.address:i for i in md.disasm(original,start)};right={i.address:i for i in md.disasm(candidate,start)}
    mapping={r['original_RVA']:r['candidate_RVA']for r in manifest['PC_mapping']}
    # Removed AND is a macro-entry to the existing general tail theorem.
    boundary=dict(mapping);boundary[cut]=cut
    def mapped(a):return boundary.get(a,a)
    rows=[];calls=[];frontiers=[];visited=set();todo=[start]
    while todo:
        at=todo.pop()
        if at in visited:continue
        visited.add(at)
        if at==cut:frontiers.append(dict(original=at,candidate=cut,kind='general-tail-lemma'));continue
        if at not in left:frontiers.append(dict(original=at,candidate=mapped(at),kind='native-external'));continue
        a=left[at];b=right[mapped(at)];assert a.mnemonic==b.mnemonic
        control=a.mnemonic.startswith('j')or a.mnemonic=='call'
        if control:
            assert len(a.operands)==len(b.operands)==1 and a.operands[0].type==b.operands[0].type==X86_OP_IMM
            assert mapped(a.operands[0].imm)==b.operands[0].imm
        else:assert a.bytes==b.bytes and a.op_str==b.op_str
        successors=[]
        if a.mnemonic=='ret':raise AssertionError('Unexpected prefix RET outside general tail')
        elif a.mnemonic=='jmp':successors=[a.operands[0].imm]
        elif a.mnemonic.startswith('j'):successors=[a.address+a.size,a.operands[0].imm]
        elif a.mnemonic=='call':
            target=a.operands[0].imm
            assert a.address+a.size==b.address+b.size # CALL pushes an actual code value.
            if target==a.address+a.size:successors=[target]
            else:
                calls.append(dict(original=a.address,candidate=b.address,target=target,same_actual_return_PC=True,opaque=True))
                frontiers.append(dict(original=a.address,candidate=b.address,kind='before-opaque-call'));successors=[]
        else:successors=[a.address+a.size]
        if a.mnemonic!='jmp'and not a.mnemonic.startswith('j')and a.mnemonic!='call':assert mapped(a.address+a.size)==b.address+b.size
        if a.mnemonic.startswith('j')and a.mnemonic!='jmp':assert mapped(a.address+a.size)==b.address+b.size
        rows.append(dict(original=a.address,candidate=b.address,mnemonic=a.mnemonic,original_bytes=a.bytes.hex(),candidate_bytes=b.bytes.hex(),successors=successors))
        todo.extend(successors)
    assert any(f['kind']=='general-tail-lemma'for f in frontiers)
    emit('physical-alias-full/compositional-normal-relation.json',dict(time_UTC=utcnow(),
        method='Instruction/CFG correspondence from shared entry until arbitrary-state tail lemma, external native boundary, or before opaque cold call; identical explicit data-state prefix by induction',
        checked_prefix_instructions=rows,frontiers=frontiers,calls=calls,
        tail_summary_sha256=sha(folder/'summary.json'),candidate_manifest_sha256=sha(ROOT/'performance-v56/fast-PFN/candidate-manifest.json'),
        entry_to_boundary_relational_property_in_successful_RAM_model=True,
        monolithic_decode_still_inconclusive=True,monolithic_unknown_sha256=sha(OUT/'physical-alias-full/inconclusive.json'),
        actual_fault_permission_debug_NMI_TSS_instruction_fetch_DMA_MMIO_PTE_AD_and_lifetime_open=True,
        cold_and_native_bodies_not_executed_no_success_stub=True,no_OS_patch_or_admission=True))
    append_bytes(ROOT/'INTERRUPTIONS.md','## v57 general alias proof publication recovery',
        'Los25pares del lema general terminaron5PROVED_NONVACUOUS/20UNSAT antes de una aserción de publicación: ruta heredada del testigo apuntaba al directorio anterior. No se sobrescribió evidencia. El intento de reanudación detectó distinta serialización SMT antes de ejecutar solver; no repitió teoremas aceptados. Se agregaron los25resultados persistidos con verificación SHA y se comprobó el CFG del prefijo por separado. UNKNOWN monolítico intacto; nuevo resultado compuesto limitado a accesos RAM exitosos.')
    print('General alias tail5/20 saved proofs sealed; common-prefix CFG',len(rows),'instructions composed; monolithic UNKNOWN retained',flush=True)

if __name__=='__main__':main()
