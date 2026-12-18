from v56_common import *
import symbolic_scalar_worker_v56 as engine
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags
from formal_guard_v56 import prove
from audit_runtime_interlocked_v55 import Resident
import z3

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());routes=read(ROOT/'performance-v55/resident-scalar-Interlocked-selection.json')['routes']
    folder=ROOT/'performance-v55/selected-route-steady386-r2/reports/run';ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();bindings=[];contracts=[]
    for route in routes:
        name=route['export'];body=route['selected_compatible_body'];raw=image.get_data(body,0x60)
        assert raw==cap.read(image.OPTIONAL_HEADER.ImageBase+body,0x60),name
        start=body+0x2b;assert image.get_data(start-5,1)==b'\xe8'and struct.unpack('<i',image.get_data(start-4,4))[0]+start==0xf2c40
        bindings.append(dict(name=name,body_RVA=body,post_PrepareWrite_RVA=start,range_bytes=len(raw),disk_resident_equal=True,sha256=hashlib.sha256(raw).hexdigest()))
        s=engine.State('Worker_'+name);frame=s.r['esp'];ptr=z3.BitVec(name+'_target',32);old=z3.BitVec(name+'_old',32)
        caller={k:z3.BitVec(name+'_caller_'+k,32)for k in engine.REGS};caller['ecx']=ptr;caller['esp']=frame+36
        original_flags=z3.BitVec(name+'_entry_flags',32)
        if name=='InterlockedIncrement':caller['eax']=engine.bv(1)
        if name=='InterlockedDecrement':caller['eax']=engine.bv(0xffffffff)
        regions=[('frame',frame,-4,44),('target',ptr,0,4)];s.memory=Regions(regions)
        slots={'edi':0,'esi':4,'ebp':8,'ebx':16,'edx':20,'ecx':24,'eax':28}
        for k,offset in slots.items():s.memory=region_store(s.memory,frame+offset,caller[k],4)
        for offset,value in[(12,frame+32),(32,original_flags)]:s.memory=region_store(s.memory,frame+offset,value,4)
        if name=='InterlockedCompareExchange':s.memory=region_store(s.memory,frame+40,caller['eax'],4)
        s.memory=region_store(s.memory,ptr,old,4);s.r['ebp']=frame;s.r['edi']=ptr
        pre=z3.And(engine.valid_flags(s),(s.flags&0x600)==0,(original_flags&engine.bv(~0xed7))==0,(original_flags&2)==2,
            z3.UGE(frame,engine.bv(0x80010000)),z3.ULE(frame,engine.bv(0xffff0000)),(frame&3)==0,
            z3.UGE(ptr,engine.bv(0x10000)),z3.ULE(ptr,engine.bv(0xfffe0000)),(ptr&3)==0,engine.disjoint(ptr,4,frame-64,128))
        points=[base+engine.bv(i)for n,base,lo,hi in regions for i in range(lo,hi)]
        inject=prove(name+'-worker-region-injectivity',pre,z3.Not(z3.Distinct(*points)));emit('scalar-workers/'+name+'-injectivity.json',inject);assert inject['accepted']
        before_load,before_store=engine.load,engine.store
        try:
            engine.load,engine.store=region_load,region_store;paths,decoded=engine.execute(image,start,s)
        finally:engine.load,engine.store=before_load,before_store
        arithmetic=oracle_arithmetic_flags
        if name in['InterlockedIncrement','InterlockedDecrement']:
            delta=caller['eax'];new=old+delta;capture=arithmetic(old,delta)
            final=capture if name.endswith('Increment')else(arithmetic(old,engine.bv(1),True)&engine.bv(~1))|(capture&1)
        elif name=='InterlockedExchangeAdd':new=old+caller['edx'];capture=final=arithmetic(old,caller['edx'])
        elif name=='InterlockedCompareExchange':new=z3.If(caller['eax']==old,caller['edx'],old);capture=final=arithmetic(caller['eax'],old,True)
        else:new=caller['edx'];capture=final=engine.bv(0x44)
        expected=dict(caller);expected['eax']=new if name in['InterlockedIncrement','InterlockedDecrement']else old
        if name=='InterlockedExchangeAdd':expected['edx']=old
        expected['esp']=frame+(44 if name=='InterlockedCompareExchange' else 40)
        spec=region_store(s.memory,ptr,new,4)
        if name=='InterlockedExchangeAdd':spec=region_store(spec,frame+20,old,4)
        else:spec=region_store(spec,frame+28,old,4)
        spec=region_store(spec,frame+32,(original_flags&engine.bv(~0x8d5))|capture,4)
        spec=region_store(spec,frame-4,(s.flags&engine.bv(~0x8d5))|capture,4)
        expected_flags=(original_flags&engine.bv(~0x8d5))|final;parts=[]
        for n,out in enumerate(paths):
            assert not hasattr(out,'external_call_boundary'),'Worker unexpectedly crosses a call boundary'
            bad=z3.Or(*[out.r[k]!=expected[k]for k in engine.REGS],out.flags!=expected_flags,out.return_pc!=region_load(s.memory,frame+36,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
            q=prove(name+'-post-PrepareWrite-worker-path-'+str(n),z3.And(pre,out.condition),bad,timeout_ms=30000)
            emit('scalar-workers/'+name+'-path-'+str(n)+'.json',q);assert q['accepted'],(name,q['status']);parts.append(q)
        record=dict(name=name,start_RVA=start,paths=parts,address_injectivity=inject,domain=str(pre),
            original_entry_FLAGS_distinct_from_live_post_prepare_FLAGS=True,private_saved_flags_and_pushfd_residual_compared=True,
            saved_ESP_slot_skipped_by_POPAD=True,full_normal_GPR_DEFINED_FLAGS_return_and_all_declared_memory=True,
            memory_extension='Injective declared bytes cover all actual accesses; undeclared bytes unchanged',
            only_post_PrepareWrite_worker_not_whole_API_or_memory_guard_certificate=True,
            IF_0_until_POPFD_and_live_DF0_assumed=True,interrupt_NMI_DMA_fault_debug_lifetime_and_MP_not_closed=True,
            no_system_admission=True)
        contracts.append(record);emit('scalar-workers/'+name+'-normal.json',record)
        print('Worker normal closed:',name,len(parts),'paths; full private flag images and GPRs',flush=True)
    emit('scalar-workers/source-and-normal-summary.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),source_RAM_sha256=sha(ram),bindings=bindings,contracts=contracts,
        selected_resident_bodies_not_bypassed_prefixes=True,old_helpers_unmodified=True,no_system_admission=True))

if __name__=='__main__':main()
