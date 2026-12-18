"""New normal alias domains for original native selected Compare64 fallback.

Eight-byte alignment from v55 is retained; equal operand pointers no longer need
disjoint logical objects. Unique physical regions still have injectivity proofs.
"""
from v56_common import *
import symbolic_scalar_worker_v56 as e
from prove_compare64_regions_v55 import Regions,region_load,region_store
from formal_guard_v56 import prove
import z3

PATTERNS=[('target-desired',(0,0,1)),('target-comparand',(0,1,0)),('desired-comparand',(0,1,1)),('all-equal',(0,0,0))]

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());results=[]
    for label,indexes in PATTERNS:
        s=e.State('CompareAlias_'+label.replace('-','_'));sp=s.r['esp']
        physical=[z3.BitVec('Alias_'+label+'_object_'+str(i),32)for i in range(max(indexes)+1)]
        target,desired_ptr,comparand_ptr=[physical[i]for i in indexes]
        s.r.update(ecx=target,edx=desired_ptr);regions=[('stack',sp,-12,12)]+[('object'+str(i),a,0,8)for i,a in enumerate(physical)]
        s.memory=Regions(regions);s.memory=region_store(s.memory,sp+4,comparand_ptr,4)
        old=region_load(s.memory,target,8);desired=region_load(s.memory,desired_ptr,8);comparand=region_load(s.memory,comparand_ptr,8)
        pre=z3.And(e.valid_flags(s),z3.UGE(sp,0x80010000),z3.ULE(sp,0xffff0000),(sp&3)==0,
            *[z3.And(z3.UGE(a,0x10000),z3.ULE(a,0xfffe0000),(a&7)==0,e.disjoint(a,8,sp-64,128))for a in physical],
            *[e.disjoint(physical[i],8,physical[j],8)for i in range(len(physical))for j in range(i)])
        points=[base+e.bv(j)for name,base,lo,hi in regions for j in range(lo,hi)]
        inject=prove('Compare64-alias-'+label+'-injectivity',pre,z3.Not(z3.Distinct(*points)),timeout_ms=30000)
        emit('Compare64-alias/'+label+'-injectivity.json',inject);assert inject['accepted']
        before_load,before_store=e.load,e.store
        try:
            e.load,e.store=region_load,region_store;paths,decoded=e.execute(image,0x3e3ec,s)
        finally:e.load,e.store=before_load,before_store
        expected=dict(s.r);expected.update(eax=z3.Extract(31,0,old),edx=z3.Extract(63,32,old),ecx=z3.Extract(63,32,desired),esp=sp+12)
        spec=region_store(s.memory,target,z3.If(old==comparand,desired,old),8)
        for offset,val in[(-4,s.r['ebx']),(-8,s.r['ebp']),(-12,s.flags)]:spec=region_store(spec,sp+offset,val,4)
        parts=[];infeasible=[]
        for n,out in enumerate(paths):
            domain=z3.And(pre,out.condition);gate=z3.Solver();gate.set(timeout=10000);gate.add(domain);answer=str(gate.check())
            assert answer!='unknown',('path feasibility UNKNOWN',label,n)
            if answer=='unsat':
                raw=gate.to_smt2().encode();path=OUT/'Compare64-alias'/label/('infeasible-'+str(n)+'.smt2');put(path,raw)
                infeasible.append(dict(path=str(path),sha256=sha(path),status='unsat'));continue
            bad=z3.Or(*[out.r[r]!=expected[r]for r in e.REGS],out.flags!=s.flags,out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
            result=prove('Compare64-alias-'+label+'-normal-'+str(n),domain,bad,timeout_ms=30000)
            emit('Compare64-alias/'+label+'-normal-'+str(n)+'.json',result);assert result['accepted'];parts.append(result)
        assert parts
        record=dict(pattern=label,physical_object_indexes=dict(target=indexes[0],desired=indexes[1],comparand=indexes[2]),
            address_injectivity=inject,normal_paths=parts,infeasible_paths=infeasible,region_bytes=len(points),
            all_GPR_defined_FLAGS_return_and_shared_physical_memory=True,
            all_operands_read_before_any_target_write=True,operand_snapshots_before_CLI_are_not_concurrent_ownership_certificates=True,
            source_sha256=sha(REF/'sources/ntoskrnl.exe'),native_body_sha256=hashlib.sha256(image.get_data(0x3e3ec,50)).hexdigest(),
            source_resident_extent_binding_sha256=sha(ROOT/'performance-v55/native-complete-CFG-extents-r3.json'),
            v55_disjoint_domain_reused_not_replayed=True,eight_byte_alignment_retained=True,
            no_fault_debug_NMI_DMA_MP_or_lifetime_admission=True)
        emit('Compare64-alias/'+label+'-contract.json',record);results.append(record)
        print('Compare64 new alias domain closed:',label,len(parts),'feasible normal paths',flush=True)
    emit('Compare64-alias/summary.json',dict(patterns=results,complete_equal_pointer_partitions_including_v55_disjoint_case=True,
        partial_unaligned_overlap_not_claimed=True,no_new_optimization_admitted=True))

if __name__=='__main__':main()
