from v56_common import *
import symbolic_ntdll_v56 as engine
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags
from formal_guard_v56 import prove
import z3

def main():
    s=engine.State('RtlLeaveRegions');sp=s.r['esp'];ptr=z3.BitVec('RtlLeaveRegions_object',32)
    rec=z3.BitVec('RtlLeaveRegions_recursion',32);lock=z3.BitVec('RtlLeaveRegions_lockcount',32);owner=z3.BitVec('RtlLeaveRegions_owner',32)
    regions=[('stack',sp,-4,8),('object',ptr,0,24)];s.memory=Regions(regions)
    for address,value in[(sp+4,ptr),(ptr+4,lock),(ptr+8,rec),(ptr+12,owner)]:s.memory=region_store(s.memory,address,value,4)
    pre=z3.And(engine.valid_flags(s),z3.UGE(sp,engine.bv(0x80010000)),z3.ULE(sp,engine.bv(0xffff0000)),(sp&3)==0,
        z3.UGE(ptr,engine.bv(0x10000)),z3.ULE(ptr,engine.bv(0xfffe0000)),(ptr&3)==0,engine.disjoint(ptr,24,sp-64,128),
        z3.UGE(rec,engine.bv(1)),z3.ULE(rec,engine.bv(0x7fffffff)),z3.UGE(lock,rec-1),z3.ULE(lock,engine.bv(0x7fffffff)),
        owner!=0,z3.Or(z3.UGT(rec,engine.bv(1)),lock==0))
    points=[base+engine.bv(i)for name,base,lo,hi in regions for i in range(lo,hi)]
    binding=prove('RtlLeave-r2-address-injectivity',pre,z3.Not(z3.Distinct(*points)))
    emit('NTDLL/RtlLeave-r2-address-injectivity.json',binding);assert binding['accepted']
    before_load,before_store=engine.load,engine.store
    try:
        engine.load,engine.store=region_load,region_store
        paths,decoded=engine.execute(pe((REF/'sources/ntdll.dll').read_bytes()),0x76d0,s)
    finally:engine.load,engine.store=before_load,before_store
    expected=dict(s.r);expected.update(eax=engine.bv(0),edx=ptr,esp=sp+8)
    spec=s.memory
    for address,value in[(ptr+4,lock-1),(ptr+8,rec-1),(ptr+12,z3.If(rec==1,engine.bv(0),owner))]:spec=region_store(spec,address,value,4)
    flags=(s.flags&engine.bv(~0x8d5))|(oracle_arithmetic_flags(lock,engine.bv(1),True)&engine.bv(~1))
    proofs=[];boundaries=[]
    for n,out in enumerate(paths):
        if hasattr(out,'external_call_boundary'):
            q=prove('RtlLeave-r2-wake-unreachable',pre,out.condition)
            emit('NTDLL/RtlLeave-r2-wake-unreachable.json',q);assert q['accepted'];boundaries.append(q);continue
        bad=z3.Or(*[out.r[k]!=expected[k]for k in engine.REGS],out.flags!=flags,out.return_pc!=region_load(s.memory,sp,4),
            *[out.memory.cells[key]!=spec.cells[key]for key in s.memory.cells])
        q=prove('RtlLeave-r2-regions-normal-'+str(n),z3.And(pre,out.condition),bad,timeout_ms=30000)
        emit('NTDLL/RtlLeave-r2-regions-normal-'+str(n)+'.json',q);assert q['accepted'],q['status'];proofs.append(q)
    assert len(proofs)==2 and len(boundaries)==1
    emit('NTDLL/RtlLeave-fast-recursive-r2-regions.json',dict(status='PROVED_NORMAL_FINITE_REGIONS',source_sha256=sha(REF/'sources/ntdll.dll'),
        source_RVA=0x76d0,decoder_sha256=sha(ROOT/'symbolic_ntdll_v56.py'),driver_sha256=sha(ROOT/'prove_ntdll_leave_regions_v56.py'),
        adapter_sha256=sha(ROOT/'prove_compare64_regions_v55.py'),address_injectivity=binding,paths=proofs,wake_unreachable=boundaries,
        region_cells=len(points),domain=str(pre),all_GPR_defined_flags_stack_residual_and_object_memory_equal=True,
        memory_extension='All actual accesses resolve to declared injective bytes; all other bytes unchanged, extending equality to arbitrary entry arrays.',
        both_recursive_and_final_paths_LOCK_DEC_lockcount=True,final_flags_are_lockcount_DEC_flags_CF0=True,
        original_LOCK_bytes_retained=True,not_concurrency_or_fault_or_debug_or_lifetime_certificate=True,
        contended_final_wake_path_not_composed=True,prior_array_attempt_retained=True,no_new_system_admission=True))
    print('RtlLeave r2:36cells, injectivity, two normal paths closed and wake excluded; locks unchanged; memory lifetime/fault/debug separate')

if __name__=='__main__':main()
