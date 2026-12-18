"""Whole staged service, arbitrary physical data aliases, opaque native/cold frontiers.

Trace-shape partitions avoid quadratic irrelevant pairs. Coverage is proved in
both directions before accepting any partition; no changed guard is assumed.
"""
from v57_common import *
import symbolic_physical_alias_full_v57 as e
from formal_guard_v57 import prove
import z3
from collections import defaultdict


def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    candidate=(ROOT/'performance-v56/fast-PFN/candidate-service.bin').read_bytes();manifest=read(ROOT/'performance-v56/fast-PFN/candidate-manifest.json')
    assert hashlib.sha256(candidate).hexdigest()==manifest['candidate_SHA256']
    mapping={r['original_RVA']:r['candidate_RVA']for r in manifest['PC_mapping']}
    class Reference:
        actual_base=base
        def get_data(self,a,n):return p.get_data(a,n)
    class Candidate:
        actual_base=base
        def get_data(self,a,n):
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)
    s=e.State('PFNFullPhysical57');s.fs_base=e.bv(0xffdff000);sp=s.r['esp'];frame=s.r['ebp']
    s.condition=z3.And(e.valid_flags(s),z3.UGE(sp,0x80010100),z3.ULE(sp,0xfffe0000),(sp&3)==0,
        z3.UGE(frame,0x80010000),z3.ULE(frame,0xfffe0000),(frame&3)==0)
    emit('physical-alias-full/plan.json',dict(time_UTC=utcnow(),new_property='Complete function relational state and data trace under stable arbitrary noninjective physical-page mapping',
        starts='FA080',stops=['RET16','588C2 before native public body','F9F60 before private complete fallback','F2C00 before cold detector call'],
        no_successful_native_or_cold_call_stub=True,
        no_old_accepted_query_replay=True,trace_shape_coverage_required_bidirectionally=True,
        fixed_instruction_source_separate_from_data=True,
        memory_accesses_modeled_as_successful_ordinary_RAM_not_CPU_validity_or_fault_certificate=True,
        no_new_candidate_binary_no_OS_integration=True))
    print('Full physical-alias symbolic decode starts; native/cold bodies remain opaque frontiers',flush=True)
    e.FEASIBILITY_TAG='full-reference';left,_=e.execute(Reference(),0xfa080,s,max_steps=160)
    e.FEASIBILITY_TAG='full-candidate';right,_=e.execute(Candidate(),0xfa080,s,max_steps=160)
    def endpoint(out):
        if hasattr(out,'fallback_frontier'):return('native',out.fallback_frontier)
        if hasattr(out,'external_call_boundary'):return('call_before',out.external_call_target)
        assert out.return_pc is not None
        return('return',16)
    def shape(out,is_reference):
        return(endpoint(out),tuple((mapping[event['pc']]if is_reference else event['pc'],event['kind'],event['width'])for event in out.events))
    lg=defaultdict(list);rg=defaultdict(list)
    for i,out in enumerate(left):lg[shape(out,True)].append(i)
    for i,out in enumerate(right):rg[shape(out,False)].append(i)
    emit('physical-alias-full/path-inventory.json',dict(reference_paths=len(left),candidate_paths=len(right),reference_shapes=len(lg),candidate_shapes=len(rg),
        reference=[dict(path=i,endpoint=endpoint(o),events=len(o.events),condition=str(o.condition))for i,o in enumerate(left)],
        candidate=[dict(path=i,endpoint=endpoint(o),events=len(o.events),condition=str(o.condition))for i,o in enumerate(right)]))
    print('Full alias decode:',len(left),'reference paths,',len(right),'candidate paths;',len(lg),len(rg),'trace partitions',flush=True)
    coverage=[];pending=[];negative=[];pairs=[];infeasible=[]
    def record(name,domain,bad):
        q=prove(name,domain,bad,timeout_ms=30000);emit('physical-alias-full/'+name+'.json',q)
        if not q['accepted']and q['status']!='REJECTED_UNSAT_DOMAIN':
            (negative if q['status']=='COUNTEREXAMPLE'else pending).append(q)
        return q
    for label,paths,groups,others,othergroups,isref in[('reference',left,lg,right,rg,True),('candidate',right,rg,left,lg,False)]:
        for index,out in enumerate(paths):
            key=shape(out,isref);matching=othergroups.get(key,[])
            covered=z3.Or(*[others[j].condition for j in matching])if matching else z3.BoolVal(False)
            q=record('PFN57-full-alias-coverage-'+label+'-'+str(index),out.condition,z3.Not(covered))
            coverage.append(dict(side=label,path=index,matching_paths=matching,proof=q))
    print('Bidirectional trace-partition coverage checked:',len(coverage),'records',flush=True)
    for key,lindices in lg.items():
        for i in lindices:
            for j in rg.get(key,[]):
                a=left[i];b=right[j];bad=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory]
                if a.return_pc is not None:bad.append(a.return_pc!=b.return_pc)
                if hasattr(a,'external_call_boundary'):bad.append(z3.BoolVal(mapping[a.external_call_boundary]!=b.external_call_boundary))
                assert len(a.events)==len(b.events)
                for x,y in zip(a.events,b.events):bad.extend([x['address']!=y['address'],x['value']!=y['value']])
                q=record('PFN57-full-alias-pair-'+str(i)+'-'+str(j),z3.And(a.condition,b.condition),z3.Or(*bad))
                row=dict(reference_path=i,candidate_path=j,endpoint=endpoint(a),events=len(a.events),proof=q)
                (infeasible if q['status']=='REJECTED_UNSAT_DOMAIN'else pairs).append(row)
    complete=bool(pairs)and all(c['proof']['accepted']for c in coverage)and all(r['proof']['accepted']for r in pairs)and not pending and not negative
    emit('physical-alias-full/summary.json',dict(time_UTC=utcnow(),reference_paths=len(left),candidate_paths=len(right),
        bidirectional_trace_shape_coverage=coverage,compared_pairs=pairs,infeasible_same_shape_pairs=infeasible,
        pending=pending,counterexamples=negative,complete_relational_normal_function_property=complete,
        all_GPR_FLAGS_extensional_physical_data_RAM_return_frontiers_and_trace_values_compared=True,
        arbitrary_stable_physical_page_aliases_no_region_disjointness=True,
        cold_helper_and_native_fallbacks_not_executed_or_stubbed=True,
        instruction_fetch_and_data_not_unified=True,
        CPU_access_validity_PTE_walk_A_D_bits_exception_debug_NMI_DMA_MMIO_ownership_lifetime_and_external_callee_composition_open=True,
        structural_partition_coverage_not_assumed_from_matching_trace_lengths=True,
        candidate_manifest_sha256=sha(ROOT/'performance-v56/fast-PFN/candidate-manifest.json'),
        no_old_accepted_proof_replay_no_system_patch_or_admission=True))
    print('Full physical-alias service property:',complete,';',len(pairs),'paired proofs,',len(infeasible),'infeasible same-shape pairs,',len(pending),'pending,',len(negative),'counterexamples',flush=True)


if __name__=='__main__':main()
