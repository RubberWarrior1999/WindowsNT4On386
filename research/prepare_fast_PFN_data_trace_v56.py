from v56_common import *

def main():
    decoder=(ROOT/'symbolic_private_reject_v56.py').read_text()
    old="""a=self.address(op,md);self.events.append(dict(pc=self.pc,kind='read',address=a,width=op.size))
        return load(self.memory,a,op.size)"""
    new="""a=self.address(op,md);value=load(self.memory,a,op.size)
        self.events.append(dict(pc=self.pc,kind='read',address=a,width=op.size,value=value));return value"""
    assert old in decoder;decoder=decoder.replace(old,new)
    decoder=decoder.replace("kind='write',address=a,width=op.size)","kind='write',address=a,width=op.size,value=fit(val,op.size*8))")
    decoder=decoder.replace("kind='write',address=self.r['esp'],width=4)","kind='write',address=self.r['esp'],width=4,value=fit(value,32))")
    decoder=decoder.replace("kind='read',address=a,width=4)","kind='read',address=a,width=4,value=value)")
    put(ROOT/'symbolic_private_data_trace_v56.py',decoder.encode())
    for tag,name in [('normal','prove_private_fast_service_v56.py'),('rejection','prove_fast_PFN_rejection_reference_v56.py')]:
        source=(ROOT/name).read_text().replace('import symbolic_scalar_prefix_v56 as e','import symbolic_private_data_trace_v56 as e').replace('import symbolic_private_reject_v56 as e','import symbolic_private_data_trace_v56 as e')
        at=source.index('    assert len(paths)==');end=source.index("\nif __name__",at)
        block="""    reference_paths=paths
    candidate=(OUT/'fast-PFN/candidate-service.bin').read_bytes()
    class CandidateImage:
        actual_base=base
        def get_data(self,a,n):
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)
    before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,fast_store;candidate_paths,_=e.execute(CandidateImage(),0xfa080,s,max_steps=120)
    finally:e.load,e.store=before_load,before_store
    mapping={r['original_RVA']:r['candidate_RVA']for r in read(OUT/'fast-PFN/candidate-manifest.json')['PC_mapping']}
    comparisons=[];infeasible=[]
    for left_index,left in enumerate(reference_paths):
        for right_index,right in enumerate(candidate_paths):
            domain=z3.And(left.condition,right.condition);solver=z3.Solver();solver.set(timeout=30000);solver.add(domain);answer=str(solver.check())
            name='FastSvc-data-trace-TAG-'+str(left_index)+'-'+str(right_index)
            raw=solver.to_smt2().encode();query_path=OUT/'fast-PFN/trace-domains'/(name+'.smt2');put(query_path,raw)
            if answer!='sat':
                record=dict(path=str(query_path),sha256=sha(query_path),status=answer,unknown_reason=solver.reason_unknown()if answer=='unknown'else None)
                emit('fast-PFN/trace-domains/'+name+'.json',record);assert answer=='unsat',(name,answer);infeasible.append(record);continue
            assert len(left.events)==len(right.events),(name,len(left.events),len(right.events))
            bad=[]
            for a,b in zip(left.events,right.events):
                assert a['kind']==b['kind']and a['width']==b['width']and mapping[a['pc']]==b['pc'],(name,a,b)
                bad.extend([a['address']!=b['address'],a['value']!=b['value']])
            proof=q(name,domain,z3.Or(*bad))
            comparisons.append(dict(reference_path=left_index,candidate_path=right_index,events=len(left.events),proof=proof,
                reference=[{k:str(v)if isinstance(v,z3.AstRef)else v for k,v in event.items()}for event in left.events],
                candidate=[{k:str(v)if isinstance(v,z3.AstRef)else v for k,v in event.items()}for event in right.events]))
    assert len(comparisons)==EXPECTED
    emit('fast-PFN/data-trace-TAG.json',dict(compared_path_pairs=comparisons,infeasible_cross_pairs=infeasible,
        all_explicit_data_access_kinds_order_widths_addresses_and_values_equal_under_PC_mapping=True,
        existing_normal_final_state_proofs_reused_not_replayed=True,injectivity_proofs_reused_by_hash_and_AST=True,
        source_manifest_sha256=sha(OUT/'fast-PFN/candidate-manifest.json'),
        implicit_pagewalk_code_fetch_TF_NMI_hardware_debug_delivery_and_lifetime_not_closed=True,no_system_admission=True))
    print('New explicit data-trace property TAG:',len(comparisons),'feasible path pairs proved, no old normal theorem replay',flush=True)
""".replace('TAG',tag).replace('EXPECTED','4'if tag=='normal'else'1')
        source=source[:at]+block+source[end:]
        put(ROOT/('prove_fast_PFN_data_trace_'+tag+'_v56.py'),source.encode())
    emit('fast-PFN/data-trace-method.json',dict(new_property='Ordered explicit data reads/writes including symbolic values, widths, addresses and mapped instruction PCs',
        existing_final_state_theorems_not_reexecuted=True,existing_region_injectivity_reused_by_hash_and_AST=True,
        symbolic_interpreter_revisited_for_new_observations_not_an_old_performance_or_CPU_campaign=True,
        hardware_watchpoint_delivery_not_inferred_from_an_explicit_memory_trace=True))

if __name__=='__main__':main()
