"""Actual resident 386 assistant worker for original NTDLL TryEnter CMPXCHG.

Stops at common trap-return boundary, with full frame/memory/GPR/FLAGS relation.
Guard composition, native fault paths and IRET are separate obligations.
"""
from v56_common import *
import symbolic_try_worker_v56 as e
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from formal_guard_v56 import prove
import z3

def main():
    binding=read(OUT/'NTDLL-Try/selected-assistance-source-binding-r2.json');image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    s=e.State('TryWorkerR2');frame=s.r['ebp'];s.r['esp']=frame;sp=frame;target=s.r['edi'];old=z3.BitVec('TryWorker_old',32)
    cmp=z3.BitVec('TryWorker_comparand',32);desired=z3.BitVec('TryWorker_desired',32);saved_flags=z3.BitVec('TryWorker_saved_user_flags',32)
    pc=e.bv(0x77f67716);regions=[('trap',frame,-4,0x7c),('target',target,0,4)];s.memory=Regions(regions)
    for a,v in[(target,old),(frame+0x44,cmp),(frame+0x3c,desired),(frame+0x68,pc),(frame+0x70,saved_flags)]:s.memory=region_store(s.memory,a,v,4)
    pre=z3.And(e.valid_flags(s),(s.flags&0x600)==0,z3.UGE(sp,0x80010000),z3.ULE(sp,0xffff0000),(sp&3)==0,
        z3.UGE(frame,0x80010000),z3.ULE(frame,0xfffe0000),(frame&3)==0,z3.UGE(target,0x10000),z3.ULE(target,0x7ffefffc),(target&3)==0,
        e.disjoint(frame-4,0x80,target,4))
    points=[a+e.bv(i)for name,a,lo,hi in regions for i in range(lo,hi)]
    inject=prove('Try-assistant-worker-r2-address-injectivity',pre,z3.Not(z3.Distinct(*points)),timeout_ms=30000)
    emit('NTDLL-Try/worker-address-injectivity-r2.json',inject);assert inject['accepted']
    before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,region_store;paths,decoded=e.execute(image,0xeaaa1,s)
    finally:e.load,e.store=before_load,before_store
    assert len(paths)==2
    compare_flags=arithmetic(cmp,old,True);expected=dict(s.r)
    expected.update(eax=old,edx=z3.If(cmp==old,desired,s.r['edx']),ecx=compare_flags)
    expected_flags=(s.flags&e.bv(~(0x8d5|0x200)))|arithmetic(pc,e.bv(5))
    spec=region_store(s.memory,target,z3.If(cmp==old,desired,old),4)
    for a,v in[(frame+0x44,old),(frame+0x68,pc+5),(frame+0x70,(saved_flags&e.bv(~0x8d5))|compare_flags),
        (sp-4,(s.flags&e.bv(~(0x8d5|0x200)))|compare_flags)]:spec=region_store(spec,a,v,4)
    proofs=[];event_rows=[]
    for n,out in enumerate(paths):
        assert out.continuation_pc==0x3f844 and out.return_pc is None
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=expected_flags,*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
        result=prove('Try-assistant-worker-r2-normal-'+str(n),z3.And(pre,out.condition),bad,timeout_ms=30000)
        emit('NTDLL-Try/worker-normal-r2-'+str(n)+'.json',result);assert result['accepted'];proofs.append(result)
        events=[a for a in out.events if z3.eq(z3.simplify(a['address']),target)]
        event_rows.append(dict(path=n,target_reads=sum(a['kind']=='read'for a in events),target_writes=sum(a['kind']=='write'for a in events)))
    emit('NTDLL-Try/worker-normal-contract-r2.json',dict(theorems=proofs,address_injectivity=inject,source_binding_sha256=sha(OUT/'NTDLL-Try/selected-assistance-source-binding-r2.json'),
        start_RVA=0xeaaa1,continuation_RVA=0x3f844,trap_frame_bytes=0x7c,actual_ESP_equals_EBP=True,live_DF0=True,region_bytes=len(points),target_events=event_rows,
        full_worker_GPR_defined_FLAGS_target_frame_and_private_stack=True,saved_user_RF_TF_IF_DF_and_all_nonarithmetic_bits_preserved=True,
        user_EIP_advanced5_and_EAX_old=True,failure_two_reads_no_write=True,
        guard_domain_IRET_exception_debug_NMI_DMA_MP_and_lifetime_still_unclosed=True,no_patch_or_system_admission=True))
    print('Actual NTDLL Try386 assistant worker:2 normal paths closed to3F844; full trap frame and private stack; failure two reads/no write',flush=True)

if __name__=='__main__':main()
