"""Compositional normal contracts: actual selected entry, proved helper, actual worker.

The helper is a proved lemma with its entry domain discharged, not a success stub.
No fault/debug/concurrency/lifetime admission follows.
"""
from v56_common import *
import symbolic_scalar_prefix_v56 as e
from prove_preparewrite_fast_v56 import FastRegions,fast_store
from prove_compare64_regions_v55 import region_load
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from formal_guard_v56 import prove
from z3.z3util import get_vars
import z3

def emit_proof(name,domain,bad):
    path=OUT/('scalar-composition/'+name+'.json')
    if path.exists():
        result=read(path);assert result['accepted']
        for label,expr in [('entry_domain',domain),('violation',z3.And(domain,bad))]:
            saved=result[label];assert sha(Path(saved['path']))==saved['sha256']
            parsed=z3.And(*z3.parse_smt2_file(saved['path']))
            assert z3.eq(z3.simplify(parsed),z3.simplify(expr)),(name,label,'cached formula mismatch')
        return result
    result=prove(name,domain,bad,timeout_ms=30000);emit('scalar-composition/'+name+'.json',result)
    assert result['accepted'],(name,result['status']);return result

def helper_spec(before,ptr,ctx,pc,pte):
    out=before.fork();sp=before.r['esp'];temp=sp-148;memory=before.memory
    for key in ['external_call_boundary','external_call_target']:
        if hasattr(out,key):delattr(out,key)
    for n in range(32):memory=fast_store(memory,temp+4*n,e.bv(0),4)
    for dst,src in[(0x44,0x1c),(0x40,0x18),(0x3c,0x14),(0x5c,0x10),(0x60,8),(0x58,4),(0x54,0),(0x70,0x20)]:
        memory=fast_store(memory,temp+dst,region_load(before.memory,ctx+src,4),4)
    for dst,val in[(0x68,pc),(0x6c,e.bv(8)),(0x64,e.bv(3)),(0x74,region_load(before.memory,ctx+12,4)+4)]:memory=fast_store(memory,temp+dst,val,4)
    for off,val in[(-4,before.r['ebp']),(-168,before.r['ebx']),(-172,before.r['esi']),(-176,before.r['edi']),(-180,e.bv(IMAGE_BASE+0xf2c52)),(-160,ptr),(-156,ptr+3),(-152,e.bv(0))]:memory=fast_store(memory,sp+off,val,4)
    out.memory=memory;out.r.update(eax=ptr&e.bv(0xfffff000),edx=(ptr+3)&e.bv(0xfffff000),ecx=pte,esp=sp+20)
    out.flags=(before.flags&e.bv(~(0x8d5|0x400)))|e.bv(0x44)
    return out

IMAGE_BASE=0

def main():
    global IMAGE_BASE
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());IMAGE_BASE=base=p.OPTIONAL_HEADER.ImageBase
    routes=read(ROOT/'performance-v55/resident-scalar-Interlocked-selection.json')['routes']
    helper_contract=read(OUT/'PrepareWrite/fast-normal-contract-r5.json');assert helper_contract['theorem']['accepted']
    worker_contracts=read(OUT/'scalar-workers/source-and-normal-summary.json')
    old_inject=read(OUT/'PrepareWrite/r2-injectivity-intra-stack.json')
    assert sha(Path(old_inject['entry_domain']['path']))==old_inject['entry_domain']['sha256']
    helper_pre=z3.parse_smt2_file(old_inject['entry_domain']['path'])[0].arg(0)
    path_domains=[]
    for part in helper_contract['theorem']['paths']:
        assert part['accepted'] and sha(Path(part['entry_domain']['path']))==part['entry_domain']['sha256']
        path_domains.append(z3.parse_smt2_file(part['entry_domain']['path'])[0])
    coverage=emit_proof('PrepareWrite-lemma-fast-path-coverage',helper_pre,z3.Not(z3.Or(*path_domains)))
    sp=z3.BitVec('ScalarFull_stack',32);ptr=z3.BitVec('ScalarFull_target',32);old=z3.BitVec('ScalarFull_old',32)
    pde=z3.BitVec('ScalarFull_PDE',32);pte=z3.BitVec('ScalarFull_PTE',32);high=z3.BitVec('ScalarFull_user_limit',32)
    pdea=e.bv(0xc0300000)+z3.LShR(ptr,22)*4;ptea=e.bv(0xc0000000)+(z3.LShR(ptr,10)&0x3ffffc);higha=e.bv(base+0x50c10)
    regions=[('stack',sp,-240,8),('target',ptr,0,4),('PDE',pdea,0,4),('PTE',ptea,0,4),('user_limit',higha,0,4)]
    domain=z3.And(z3.UGE(sp,0x80010000),z3.ULE(sp,0xffff0000),(sp&3)==0,z3.UGE(ptr,0x10000),z3.ULE(ptr,0xfffe0000),(ptr&3)==0,
        (pde&0x83)==3,(pte&3)==3,z3.ULT(pte&e.bv(0xfffff000),0x2000000),
        z3.Or(z3.ULT(pte&e.bv(0xfffff000),0xa0000),z3.UGE(pte&e.bv(0xfffff000),0x100000)),
        z3.If(z3.ULT(ptr,0x80000000),z3.And(z3.ULT(ptr,high),(pde&4)!=0,(pte&4)!=0),(pte&4)==0))
    for i,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:i]:domain=z3.And(domain,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    inject=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('ScalarFull_i_'+name,32);j=z3.BitVec('ScalarFull_j_'+name,32)
        inject.append(emit_proof('ScalarFull-intra-'+name,z3.And(domain,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j),a+lo+i==a+lo+j))
        for name2,b,lo2,hi2 in regions[:n]:
            inject.append(emit_proof('ScalarFull-cross-'+name+'-'+name2,z3.And(domain,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2)),a+lo+i==b+lo2+j))
    results=[]
    for route in routes:
        name=route['export'];body=route['selected_compatible_body'];jump=route['resident_jump'];original_instruction=base+jump['RVA']
        class Image:
            actual_base=base
            def get_data(self,a,n):
                raw=bytearray(p.get_data(a,n))
                for r in routes:
                    for start,data in [(r['resident_jump']['RVA'],bytes.fromhex(r['resident_jump']['bytes'])),(r['helper_prefix_RVA'],bytes.fromhex(r['helper_resident_jump']))]:
                        for index,value in enumerate(data):
                            if a<=start+index<a+len(raw):raw[start+index-a]=value
                return bytes(raw)
        s=e.State('Full_'+name);s.r.update(esp=sp,ecx=ptr);s.memory=FastRegions(regions)
        for a,val in[(ptr,old),(pdea,pde),(ptea,pte),(higha,high)]:s.memory=fast_store(s.memory,a,val,4)
        caller=dict(s.r);flags=s.flags
        # The helper lemma has explicit conservative stack/context bounds.
        # Prove composition only where the nested frame satisfies those bounds;
        # the wider first attempt remains a recorded counterexample to composition.
        pre=z3.And(domain,e.valid_flags(s),z3.UGE(sp,0x80010100),z3.ULE(sp,0xfffe0000));s.condition=pre
        before_load,before_store=e.load,e.store
        try:
            e.load,e.store=region_load,fast_store;prefix,decoded=e.execute(Image(),route['export_RVA'],s,max_steps=100)
        finally:e.load,e.store=before_load,before_store
        assert len(prefix)==1 and prefix[0].external_call_target==0xf2c40
        at=prefix[0];frame=sp-36;body_caller=dict(caller)
        if name.endswith('Increment'):body_caller['eax']=e.bv(1)
        elif name.endswith('Decrement'):body_caller['eax']=e.bv(0xffffffff)
        elif name=='InterlockedCompareExchange':body_caller['eax']=region_load(s.memory,sp+4,4)
        elif name=='InterlockedExchange':body_caller['eax']=old
        expected_prefix=dict(body_caller);expected_prefix.update(ebp=frame,esp=frame-16,ebx=e.bv(base),edi=ptr,eax=e.bv(original_instruction))
        prefix_spec=s.memory;prefix_spec=fast_store(prefix_spec,sp-4,flags,4)
        slots={'edi':0,'esi':4,'ebp':8,'ebx':16,'edx':20,'ecx':24,'eax':28}
        for reg,off in slots.items():prefix_spec=fast_store(prefix_spec,frame+off,body_caller[reg],4)
        for off,val in[(12,sp-4),(-4,e.bv(4)),(-8,e.bv(original_instruction)),(-12,frame),(-16,ptr)]:prefix_spec=fast_store(prefix_spec,frame+off,val,4)
        expected_prefix_flags=(flags&e.bv(~(0x8d5|0x200)))|arithmetic(e.bv(0),ptr)
        bad=z3.Or(*[at.r[k]!=expected_prefix[k]for k in e.REGS],at.flags!=expected_prefix_flags,*[at.memory.cells[k]!=prefix_spec.cells[k]for k in s.memory.cells])
        prefix_proof=emit_proof(name+'-selected-entry-to-helper-r2',at.condition,bad)
        callee=at.fork();callee.r['esp']=callee.r['esp']-4
        callee.memory=fast_store(callee.memory,callee.r['esp'],e.bv(base+at.pc+5),4)
        callee.events.append(dict(pc=at.pc,kind='write',address=callee.r['esp'],width=4))
        values={'PrepareWriteFast_esp':callee.r['esp'],'PrepareWriteFast_flags':callee.flags,'PW_target':ptr,'PW_saved_context':frame,
            'PW_width':e.bv(4),'PW_original_instruction':e.bv(original_instruction),'PW_PDE':pde,'PW_PTE':pte,'PW_highest_user_address':high}
        variables=get_vars(helper_pre);assert all(str(v)in values for v in variables),[str(v)for v in variables]
        instantiated=z3.substitute(helper_pre,*[(v,values[str(v)])for v in variables])
        helper_domain=emit_proof(name+'-actual-helper-precondition-r2',pre,z3.Not(instantiated))
        # Apply only the previously proved actual-resident fast-helper relation.
        # Its four-path coverage, precondition, source hash and exact memory spec
        # are recorded; no native MM call is claimed to return successfully.
        worker=helper_spec(callee,ptr,frame,e.bv(original_instruction),pte);worker.condition=pre
        assert z3.is_true(z3.simplify(worker.r['esp']==frame))
        before_load,before_store=e.load,e.store
        try:
            e.load,e.store=region_load,fast_store;paths,tail_decoded=e.execute(Image(),body+0x2b,worker,max_steps=100)
        finally:e.load,e.store=before_load,before_store
        if name in ['InterlockedIncrement','InterlockedDecrement']:
            delta=body_caller['eax'];new=old+delta;capture=arithmetic(old,delta)
            final=capture if name.endswith('Increment')else(arithmetic(old,e.bv(1),True)&e.bv(~1))|(capture&1)
        elif name=='InterlockedExchangeAdd':new=old+caller['edx'];capture=final=arithmetic(old,caller['edx'])
        elif name=='InterlockedCompareExchange':new=z3.If(body_caller['eax']==old,caller['edx'],old);capture=final=arithmetic(body_caller['eax'],old,True)
        else:new=caller['edx'];capture=final=e.bv(0x44)
        expected=dict(caller);expected.update(eax=new if name in ['InterlockedIncrement','InterlockedDecrement']else old,esp=sp+(8 if name=='InterlockedCompareExchange'else 4))
        if name=='InterlockedExchangeAdd':expected['edx']=old
        spec=fast_store(worker.memory,ptr,new,4);spec=fast_store(spec,frame+(20 if name=='InterlockedExchangeAdd'else 28),old,4)
        spec=fast_store(spec,frame+32,(flags&e.bv(~0x8d5))|capture,4);spec=fast_store(spec,frame-4,(worker.flags&e.bv(~0x8d5))|capture,4)
        tail_proofs=[]
        for index,out in enumerate(paths):
            assert not hasattr(out,'external_call_boundary')
            bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=((flags&e.bv(~0x8d5))|final),out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
            tail_proofs.append(emit_proof(name+'-composed-fast-normal-'+str(index),out.condition,bad))
        item=dict(name=name,entry_RVA=route['export_RVA'],selected_body_RVA=body,prefix_proof=prefix_proof,helper_domain=helper_domain,tail_proofs=tail_proofs,
            Exchange_initial_target_read_before_CLI_preserved=name=='InterlockedExchange',memory_region_bytes=264,
            helper_lemma_sha256=sha(OUT/'PrepareWrite/fast-normal-contract-r5.json'),worker_relation_sha256=sha(OUT/('scalar-workers/'+name+'-normal.json')),
            all_normal_GPR_defined_FLAGS_return_and_full_declared_memory=True,actual_helper_body_reused_as_proved_lemma=True,
            conservative_entry_ESP_range=[0x80010100,0xfffe0000],wider_stack_domain_not_claimed=True,
            faults_COW_debug_NMI_DMA_MP_and_lifetime_unclosed=True,no_system_admission=True)
        emit('scalar-composition/'+name+'-contract.json',item);results.append(item)
        print('Composed actual selected scalar:',name,'prefix + qualified helper +',len(paths),'worker paths',flush=True)
    emit('scalar-composition/normal-summary.json',dict(contracts=results,source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        resident_route_binding_sha256=sha(ROOT/'performance-v55/resident-scalar-Interlocked-selection.json'),helper_coverage=coverage,
        injectivity_proofs=inject,no_memory_guard_removed=True,no_system_admission=True))

if __name__=='__main__':main()
