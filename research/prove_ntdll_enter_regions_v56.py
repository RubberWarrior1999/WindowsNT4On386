from v56_common import *
import symbolic_ntdll_tls_v56 as engine
from prove_compare64_regions_v55 import Regions,region_load,region_store
from formal_guard_v56 import prove
import z3

def main():
    s=engine.State('RtlEnterRegions');sp=s.r['esp'];ptr=z3.BitVec('RtlEnter_object',32);teb=z3.BitVec('RtlEnter_TEB',32)
    tid=z3.BitVec('RtlEnter_TID',32);rec=z3.BitVec('RtlEnter_recursion',32);lock=z3.BitVec('RtlEnter_lockcount',32);owner=z3.BitVec('RtlEnter_owner',32)
    s.fs_base=teb;regions=[('stack',sp,-4,8),('object',ptr,0,24),('TEB',teb,0x18,0x28)];s.memory=Regions(regions)
    for address,value in[(sp+4,ptr),(ptr+4,lock),(ptr+8,rec),(ptr+12,owner),(ptr+0x14,engine.bv(0)),(teb+0x18,teb),(teb+0x24,tid)]:s.memory=region_store(s.memory,address,value,4)
    free=z3.And(lock==0xffffffff,rec==0,owner==0)
    recursive=z3.And(z3.UGE(rec,engine.bv(1)),z3.ULE(rec,engine.bv(0x7ffffffe)),z3.UGE(lock,rec-1),z3.ULE(lock,engine.bv(0x7ffffffe)),owner==tid)
    pre=z3.And(engine.valid_flags(s),z3.UGE(sp,engine.bv(0x80010000)),z3.ULE(sp,engine.bv(0xffff0000)),(sp&3)==0,
        *[z3.And(z3.UGE(p,engine.bv(0x10000)),z3.ULE(p,engine.bv(0xfffe0000)),(p&3)==0)for p in[ptr,teb]],
        engine.disjoint(ptr,24,sp-64,128),engine.disjoint(teb,0x100,sp-64,128),engine.disjoint(ptr,24,teb,0x100),tid!=0,z3.Or(free,recursive))
    points=[base+engine.bv(i)for name,base,lo,hi in regions for i in range(lo,hi)]
    binding=prove('RtlEnter-address-injectivity',pre,z3.Not(z3.Distinct(*points)));emit('NTDLL/RtlEnter-address-injectivity.json',binding);assert binding['accepted']
    before_load,before_store=engine.load,engine.store
    try:
        engine.load,engine.store=region_load,region_store
        paths,decoded=engine.execute(pe((REF/'sources/ntdll.dll').read_bytes()),0x7600,s)
    finally:engine.load,engine.store=before_load,before_store
    expected=dict(s.r);expected.update(eax=engine.bv(0),ecx=teb,edx=ptr,esp=sp+8)
    spec=s.memory
    for address,value in[(ptr+4,lock+1),(ptr+8,z3.If(free,engine.bv(1),rec+1)),(ptr+12,tid)]:spec=region_store(spec,address,value,4)
    flags=(s.flags&engine.bv(~0x8d5))|engine.bv(0x44)
    results=[];boundaries=[]
    for n,out in enumerate(paths):
        if hasattr(out,'external_call_boundary'):
            q=prove('RtlEnter-wait-boundary-unreachable',pre,out.condition);emit('NTDLL/RtlEnter-wait-boundary-unreachable.json',q);assert q['accepted'];boundaries.append(q);continue
        q=prove('RtlEnter-regions-normal-'+str(n),z3.And(pre,out.condition),z3.Or(*[out.r[k]!=expected[k]for k in engine.REGS],
            ((out.flags^flags)&engine.bv(~0x10))!=0,out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells]))
        emit('NTDLL/RtlEnter-regions-normal-'+str(n)+'.json',q);assert q['accepted'],q['status'];results.append(q)
    assert len(results)==2 and len(boundaries)==1
    emit('NTDLL/RtlEnter-free-recursive-normal.json',dict(source_sha256=sha(REF/'sources/ntdll.dll'),source_RVA=0x7600,
        decoder_sha256=sha(ROOT/'symbolic_ntdll_tls_v56.py'),driver_sha256=sha(ROOT/'prove_ntdll_enter_regions_v56.py'),
        region_byte_count=len(points),address_injectivity=binding,paths=results,wait_unreachable=boundaries,domain=str(pre),
        FS_base_equal_valid_TEB_and_self_pointer_assumed=True,SpinCount_zero_domain=True,
        full_normal_GPR_defined_FLAGS_object_and_stack=True,endpoint_AF_undefined_not_chosen=True,
        LOCK_INC_retained_and_not_a_MP_or_fault_certificate=True,contended_wait_and_spin_paths_unclosed=True,
        memory_extension='Every accessed byte resolves injectively to declared regions; undeclared memory unchanged.',
        no_new_system_admission=True))
    print('RtlEnter: free and recursive normal paths closed; explicit FS/TEB, AF undefined; wait/spin paths remain outside domain')

if __name__=='__main__':main()
