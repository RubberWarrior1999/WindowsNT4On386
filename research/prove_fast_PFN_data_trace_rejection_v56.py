"""Full actual private fast QSI service normal return, warm accepted CPU domain.

Does not certify the surrounding syscall privilege transition or native fallback.
"""
from v56_common import *
import symbolic_private_data_trace_v56 as e
from prove_preparewrite_fast_v56 import FastRegions,fast_store
from prove_compare64_regions_v55 import region_load
from formal_guard_v56 import prove
import z3

def q(name,domain,bad):
    path=OUT/('private-fast-service/'+name+'.json')
    if path.exists():
        r=read(path);assert r['accepted']
        for f,expr in [('entry_domain',domain),('violation',z3.And(domain,bad))]:
            saved=r[f];assert sha(Path(saved['path']))==saved['sha256']
            assert z3.eq(z3.simplify(z3.And(*z3.parse_smt2_file(saved['path']))),z3.simplify(expr)),(name,f)
        return r
    r=prove(name,domain,bad,timeout_ms=30000);emit('private-fast-service/'+name+'.json',r);assert r['accepted'],(name,r['status']);return r

def main():
    assert read(OUT/'private-fast-service/source-binding.json')['body_bytes']==346
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    class Image:
        actual_base=base
        def get_data(self,a,n):return p.get_data(a,n)
    s=e.State('PrivateFastService');sp=s.r['esp'];frame=s.r['ebp'];s.fs_base=e.bv(0xffdff000)
    ptr=z3.BitVec('FastSvc_target',32);old=z3.BitVec('FastSvc_old',32);desired=z3.BitVec('FastSvc_desired',32);cmp=z3.BitVec('FastSvc_comparand',32)
    thread=z3.BitVec('FastSvc_thread',32);userflags=z3.BitVec('FastSvc_user_flags',32);pde=z3.BitVec('FastSvc_PDE',32);pte=z3.BitVec('FastSvc_PTE',32);limit=z3.BitVec('FastSvc_limit',32)
    pdea=e.bv(0xc0300000)+z3.LShR(ptr,22)*4;ptea=e.bv(0xc0000000)+(z3.LShR(ptr,10)&0x3ffffc)
    regions=[('stack',sp,-24,20),('trap',frame,0x6c,0x74),('target',ptr,0,4),('thread',thread,0x128,0x138),
        ('PCR_thread',e.bv(0xffdff124),0,4),('PCR_IRQL',e.bv(0xffdff024),0,1),('processors',e.bv(base+0x4b440),0,1),
        ('CPU_cache',e.bv(base+0xf9c90),0,1),('user_limit',e.bv(base+0x50c10),0,4),('PDE',pdea,0,4),('PTE',ptea,0,4)]
    s.memory=FastRegions(regions)
    for a,value,n in[(sp+4,e.bv(0x386ca500),4),(sp+8,ptr,4),(sp+12,desired,4),(sp+16,cmp,4),(ptr,old,4),
        (frame+0x6c,e.bv(0x1b),4),(frame+0x70,userflags,4),(thread+0x128,frame,4),(thread+0x137,e.bv(1,8),1),
        (e.bv(0xffdff124),thread,4),(e.bv(0xffdff024),e.bv(0,8),1),(e.bv(base+0x4b440),e.bv(1,8),1),
        (e.bv(base+0xf9c90),e.bv(1,8),1),(e.bv(base+0x50c10),limit,4),(pdea,pde,4),(ptea,pte,4)]:s.memory=fast_store(s.memory,a,value,n)
    pfn=pte&e.bv(0xfffff000)
    pre=z3.And(e.valid_flags(s),(userflags&0x20000)==0,
        *[z3.And(z3.UGE(a,0x80010000),z3.ULE(a,0xfffd0000),(a&3)==0)for a in[sp,frame,thread]],
        z3.UGE(ptr,0x10000),z3.ULE(ptr,0x7ffefffc),z3.ULT(ptr+3,limit),(ptr&0xfff)<=0xffc,
        (pde&0x87)==7,(pte&7)==7,z3.Or(z3.UGE(pfn,0x2000000),z3.And(z3.UGE(pfn,0xa0000),z3.ULT(pfn,0x100000))))
    for n,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:n]:pre=z3.And(pre,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    inject=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('FastSvc_i_'+name,32);j=z3.BitVec('FastSvc_j_'+name,32)
        if hi-lo>1:inject.append(q('FastSvc-reject-intra-'+name,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j),a+lo+i==a+lo+j))
        for name2,b,lo2,hi2 in regions[:n]:inject.append(q('FastSvc-reject-cross-'+name+'-'+name2,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2)),a+lo+i==b+lo2+j))
    s.condition=pre;before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,fast_store;paths,decoded=e.execute(Image(),0xfa080,s,max_steps=120)
    finally:e.load,e.store=before_load,before_store
    reference_paths=paths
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
            name='FastSvc-data-trace-rejection-'+str(left_index)+'-'+str(right_index)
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
    assert len(comparisons)==1
    emit('fast-PFN/data-trace-rejection.json',dict(compared_path_pairs=comparisons,infeasible_cross_pairs=infeasible,
        all_explicit_data_access_kinds_order_widths_addresses_and_values_equal_under_PC_mapping=True,
        existing_normal_final_state_proofs_reused_not_replayed=True,injectivity_proofs_reused_by_hash_and_AST=True,
        source_manifest_sha256=sha(OUT/'fast-PFN/candidate-manifest.json'),
        implicit_pagewalk_code_fetch_TF_NMI_hardware_debug_delivery_and_lifetime_not_closed=True,no_system_admission=True))
    print('New explicit data-trace property rejection:',len(comparisons),'feasible path pairs proved, no old normal theorem replay',flush=True)

if __name__=='__main__':main()
