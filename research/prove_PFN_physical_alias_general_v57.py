"""Existing PFN tail: relational equality with arbitrary data-page aliases.

Fixed instruction bytes are separate from ordinary physical data RAM. This is
not a proof of paging faults, MMIO, self-modifying code, debug or object lifetime.
"""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
import z3


def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    candidate=(ROOT/'performance-v56/fast-PFN/candidate-service.bin').read_bytes()
    manifest=read(ROOT/'performance-v56/fast-PFN/candidate-manifest.json')
    assert hashlib.sha256(candidate).hexdigest()==manifest['candidate_SHA256']
    class Reference:
        actual_base=base
        def get_data(self,a,n):return p.get_data(a,n)
    class Candidate:
        actual_base=base
        def get_data(self,a,n):
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)
    s=e.State('PhysicalAliasGeneral57');sp=s.r['esp'];frame=s.r['ebp'];ptr=s.r['ecx']
    pre=z3.BoolVal(True) # Algebraic successful-access semantics; all addresses/FLAGS allowed, no CPU fault-validity claim
    s.condition=pre;e.FEASIBILITY_TAG='reference';left,_=e.execute(Reference(),0xfa17e,s,max_steps=80)
    e.FEASIBILITY_TAG='candidate';right,_=e.execute(Candidate(),0xfa17e,s,max_steps=80)
    emit('physical-alias-general/path-inventory.json',dict(reference_paths=len(left),candidate_paths=len(right),
        reference_conditions=[str(p.condition)for p in left],candidate_conditions=[str(p.condition)for p in right],
        no_injective_page_map_or_data_region_disjointness_assumption=True))
    mapping={r['original_RVA']:r['candidate_RVA']for r in manifest['PC_mapping']}
    proven=[];infeasible=[];pending=[];negative=[]
    for i,a in enumerate(left):
        for j,b in enumerate(right):
            domain=z3.And(a.condition,b.condition)
            kind_a='fallback'if hasattr(a,'fallback_frontier')else'return'
            kind_b='fallback'if hasattr(b,'fallback_frontier')else'return'
            bad=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory,z3.BoolVal(kind_a!=kind_b)]
            if a.return_pc is not None and b.return_pc is not None:bad.append(a.return_pc!=b.return_pc)
            elif(a.return_pc is None)!=(b.return_pc is None):bad.append(z3.BoolVal(True))
            if len(a.events)!=len(b.events):bad.append(z3.BoolVal(True))
            else:
                for x,y in zip(a.events,b.events):
                    bad.append(z3.BoolVal(x['kind']!=y['kind']or x['width']!=y['width']or mapping.get(x['pc'])!=y['pc']))
                    bad.extend([x['address']!=y['address'],x['value']!=y['value']])
            name='PFN57-physical-alias-general-'+str(i)+'-'+str(j)
            if (OUT/'physical-alias-general'/(name+'.json')).exists():
                result=read(OUT/'physical-alias-general'/(name+'.json'))
                for label,expression in [('entry_domain',domain),('violation',z3.And(domain,z3.Or(*bad)))]:
                    if label not in result:continue
                    saved=result[label];assert sha(Path(saved['path']))==saved['sha256']
                    solver=z3.Solver();solver.set(timeout=30000);solver.add(expression)
                    assert hashlib.sha256(solver.to_smt2().encode()).hexdigest()==saved['sha256']
            else:result=prove(name,domain,z3.Or(*bad),timeout_ms=30000)
            emit('physical-alias-general/'+name+'.json',result)
            row=dict(reference_path=i,candidate_path=j,end_kind=kind_a,events=len(a.events),proof=result)
            if result['accepted']:proven.append(row)
            elif result['status']=='REJECTED_UNSAT_DOMAIN':infeasible.append(row)
            elif result['status']=='COUNTEREXAMPLE':negative.append(row)
            else:pending.append(row)
    witnesses=[]
    for label,destination in[('saved_stack_register',sp+4),('saved_user_flags',frame+0x70)]:
        condition=z3.And(pre,e.physical(ptr)==e.physical(destination))
        solver=z3.Solver();solver.set(timeout=30000);solver.add(condition);path=OUT/'physical-alias-general'/('alias-domain-'+label+'.smt2')
        put(path,solver.to_smt2().encode());answer=str(solver.check())
        witnesses.append(dict(label=label,path=str(path),sha256=sha(path),status=answer,witness=str(solver.model())if answer=='sat'else None,unknown_reason=solver.reason_unknown()if answer=='unknown'else None))
    complete=bool(proven)and not pending and not negative and all(r['status']=='sat'for r in witnesses)
    emit('physical-alias-general/summary.json',dict(time_UTC=utcnow(),proven_path_pairs=proven,infeasible_pairs=infeasible,pending=pending,counterexamples=negative,
        noninjective_alias_domain_witnesses=witnesses,all_cross_pairs_classified=len(left)*len(right)==len(proven)+len(infeasible)+len(pending)+len(negative),
        relational_tail_property_closed_in_model=complete,
        all_GPR_FLAGS_extensional_physical_data_memory_return_and_explicit_trace_compared=True,
        physical_page_mapping_arbitrary_stable_and_may_alias=True,linear_data_regions_not_required_disjoint=True,
        initial_raw_PTE_EDX_arbitrary_no_guard_success_or_windows_mapping_claim=True,
        fixed_instruction_source_not_unified_code_data_memory=True,
        actual_POPFD_image_validity_pagewalk_fault_debug_NMI_DMA_MMIO_and_lifetime_not_certified=True,
        source_plan_sha256=sha(OUT/'physical-alias-general/plan.json'),parent_candidate_manifest_sha256=sha(ROOT/'performance-v56/fast-PFN/candidate-manifest.json'),
        no_old_accepted_query_replay_no_new_code_patch_or_admission=True))
    print('Physical data alias tail:',len(proven),'proved pairs,',len(infeasible),'infeasible,',len(pending),'pending,',len(negative),'counterexamples; model closed',complete,flush=True)


if __name__=='__main__':main()
