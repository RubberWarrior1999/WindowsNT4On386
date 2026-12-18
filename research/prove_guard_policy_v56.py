"""Actual adapted guard classification; keeps every protection predicate.

Readable metadata is assumed. Does not prove hardware translations or native MM.
"""
from v56_common import *
import symbolic_preparewrite_guard_v56 as e
from prove_preparewrite_fast_v56 import FastRegions,fast_store
from prove_compare64_regions_v55 import region_load
from formal_guard_v56 import prove
import z3

def q(name,domain,bad):
    path=OUT/('PrepareWrite-guard/'+name+'.json')
    if path.exists():
        result=read(path);assert result['accepted']
        for field,expr in [('entry_domain',domain),('violation',z3.And(domain,bad))]:
            saved=result[field];assert sha(Path(saved['path']))==saved['sha256']
            assert z3.eq(z3.simplify(z3.And(*z3.parse_smt2_file(saved['path']))),z3.simplify(expr))
        return result
    result=prove(name,domain,bad,timeout_ms=30000);emit('PrepareWrite-guard/'+name+'.json',result);assert result['accepted'],(name,result['status']);return result

def policy(e,ptr,limit,pde,pte):
    user=z3.ULT(ptr,0x80000000);pfn=pte&e.bv(0xfffff000)
    bad_pfn=z3.Or(z3.UGE(pfn,0x2000000),z3.And(z3.UGE(pfn,0xa0000),z3.ULT(pfn,0x100000)))
    bad_permissions=z3.If(user,z3.Or((pde&4)==0,(pte&4)==0),(pte&4)!=0)
    return z3.If(z3.And(user,z3.UGE(ptr,limit)),1,z3.If((pde&1)==0,2,z3.If((pde&0x80)!=0,1,
        z3.If((pte&1)==0,2,z3.If(z3.Or(bad_pfn,bad_permissions),1,z3.If(z3.Or((pde&2)==0,(pte&2)==0),3,0))))))

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    s=e.State('PrepareGuard');frame=s.r['ebp'];s.r['ebx']=e.bv(base)
    ptr=z3.BitVec('Guard_cursor',32);pde=z3.BitVec('Guard_PDE',32);pte=z3.BitVec('Guard_PTE',32);limit=z3.BitVec('Guard_limit',32)
    pdea=e.bv(0xc0300000)+z3.LShR(ptr,22)*4;ptea=e.bv(0xc0000000)+(z3.LShR(ptr,10)&0x3ffffc);high=e.bv(base+0x50c10)
    regions=[('cursor',frame,-0x9c,-0x98),('PDE',pdea,0,4),('PTE',ptea,0,4),('limit',high,0,4)];s.memory=FastRegions(regions)
    for a,v in[(frame-0x9c,ptr),(pdea,pde),(ptea,pte),(high,limit)]:s.memory=fast_store(s.memory,a,v,4)
    pre=z3.And(e.valid_flags(s),(s.flags&0x600)==0,z3.UGE(frame,0x80010000),z3.ULE(frame,0xfffe0000),(frame&3)==0,z3.UGE(ptr,0x10000),z3.ULE(ptr,0xfffe0000))
    for n,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:n]:pre=z3.And(pre,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    points=[a+e.bv(i)for name,a,lo,hi in regions for i in range(lo,hi)]
    inject=q('PrepareGuard-address-injectivity',pre,z3.Not(z3.Distinct(*points)))
    s.condition=pre;before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,fast_store;paths,decoded=e.execute(image,0xf2cff,s,max_steps=100)
    finally:e.load,e.store=before_load,before_store
    expected=policy(e,ptr,limit,pde,pte);proofs=[];counts={0:0,1:0,2:0,3:0}
    for index,out in enumerate(paths):
        assert hasattr(out,'guard_outcome')and not hasattr(out,'external_call_boundary');counts[out.guard_outcome]+=1
        bad=z3.Or(expected!=out.guard_outcome,out.r['edi']!=ptr,*[out.r[k]!=s.r[k]for k in ['ebp','ebx','esi','esp']],*[out.memory.cells[k]!=s.memory.cells[k]for k in s.memory.cells])
        if out.guard_outcome in [0,3]:
            defined_flags=(s.flags&e.bv(~0x8d5))|e.bv(0x44 if out.guard_outcome==3 else 0)
            bad=z3.Or(bad,out.r['eax']!=(pte&e.bv(0xfffff000)),out.r['ecx']!=pte,out.r['edx']!=pde,((out.flags^defined_flags)&e.bv(~0x10))!=0)
        proofs.append(q('PrepareGuard-policy-path-'+str(index),out.condition,bad))
    coverage=q('PrepareGuard-four-frontier-coverage',pre,z3.Not(z3.Or(*[out.condition for out in paths])))
    emit('PrepareWrite-guard/policy-contract.json',dict(paths=proofs,coverage=coverage,address_injectivity=inject,path_counts=counts,
        source_sha256=sha(REF/'sources/ntoskrnl.exe'),resident_body_binding_sha256=sha(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json'),
        adapted_helper_not_an_original_NT4_native_function=True,all32bit_PDE_PTE_words_in_readable_disjoint_metadata_domain=True,
        outcomes=['validated writable','reject','absent resolution needed','read-only resolution needed'],
        preserved_checks=['user probe limit','PDE present and noPS','PTE present','PFN below32MiB and outside VGA hole','user U/S at both levels; kernel supervisor PTE','PDE and PTE write bits'],
        classification_only_not_successful_COW_or_page_in=True,live_metadata_permissions_translation_faults_and_lifetime_not_proved=True,
        all_explicit_memory_unchanged=True,all_GPR_defined_FLAGS_at_writable_and_readonly_frontiers=True,
        no_validation_removed_or_new_candidate_admitted=True))
    print('PrepareWrite actual guard policy:',len(paths),'normal frontier paths; counts',counts,'; protections preserved, native resolution not stubbed',flush=True)

if __name__=='__main__':main()
