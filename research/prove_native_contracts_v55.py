"""New byte-decoded contracts for NT4 native leaves; memory/CPU layers remain explicit."""
from symbolic_native_v55 import *
import importlib

def query(name,pre,violation):
    # Reuse the NT4 non-vacuity discipline, never another OS's theorem.
    source=(ROOT/'formal_guard_v50.py').read_text().replace('from v50_common import *','from v55_common import *')
    put(ROOT/'formal_guard_v55.py',source.encode())
    guard=importlib.import_module('formal_guard_v55')
    return guard.prove(name,pre,violation,timeout_ms=30000)

def common(s):
    return z3.And(valid_flags(s),z3.UGE(s.r['esp'],bv(0x80010000)),z3.ULE(s.r['esp'],bv(0xffff0000)),(s.r['esp']&3)==0)
def pointer(a,n=8):return z3.And(z3.UGE(a,bv(0x10000)),z3.ULE(a,bv(0xfffe0000)),(a&(n-1))==0)
def away(s,a,n):return disjoint(a,n,s.r['esp']-bv(64),128)
def register_violation(out,expected):return z3.Or(*[out.r[r]!=expected[r] for r in REGS])
def copy_expected(s):return dict(s.r)
def oracle_arithmetic_flags(a,b,subtract=False):
    # Wide signed/nibble arithmetic, independent of the executor's XOR formulas.
    # Keep the bit-vector domain to avoid an unnecessary mixed Int/array theory.
    ai=z3.ZeroExt(1,a);bi=z3.ZeroExt(1,b);sa=z3.SignExt(1,a);sb=z3.SignExt(1,b)
    result=a-b if subtract else a+b;wide=sa-sb if subtract else sa+sb
    values=dict(CF=z3.ULT(ai,bi) if subtract else z3.UGE(ai+bi,bv(2**32,33)),PF=parity(result),
        AF=z3.ULT(z3.Extract(3,0,a),z3.Extract(3,0,b)) if subtract else z3.UGE(z3.ZeroExt(1,z3.Extract(3,0,a))+z3.ZeroExt(1,z3.Extract(3,0,b)),bv(16,5)),
        ZF=result==0,SF=z3.Extract(31,31,result)==1,OF=z3.Or(wide<bv(-(2**31),33),wide>bv(2**31-1,33)))
    flags=bv(0)
    for name,value in values.items():flags=flags|z3.If(value,bv(1<<BITS[name]),bv(0))
    return flags

def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());proofs=[]
    def publish(name,start,s,pre,expected,mem,flags,mask=0xffffffff,footprint=None):
        published=OUT/'native-contracts'/(name+'.json')
        if published.exists():
            prior=read(published);assert prior['source_sha256']==sha(source)
            for part in prior['paths']:
                assert part['accepted']
                for field in ['entry_domain','violation']:assert sha(part[field]['path'])==part[field]['sha256']
            proofs.append(dict(name=name,path='native-contracts/'+name+'.json',paths=len(prior['paths']),reused_verified=True,status='PROVED_NORMAL'))
            return []
        paths,decoded=execute(image,start,s);parts=[]
        for index,out in enumerate(paths):
            prior_attempt=OUT/'proof-attempts'/(name+'-path-'+str(index)+'.json')
            if prior_attempt.exists() and read(prior_attempt).get('accepted'):
                result=read(prior_attempt)
                for field in ['entry_domain','violation']:assert sha(result[field]['path'])==result[field]['sha256']
                parts.append(result);continue
            expected_memory=mem(out) if callable(mem) else mem
            memory_violation=out.memory!=expected_memory
            if footprint is not None:
                # Both arrays are constructed only by stores over the entry
                # array (and specification ITEs). Prove store-address coverage
                # plus all footprint bytes; all other bytes are unchanged.
                addresses=[]
                def stores(array):
                    if z3.eq(array,s.memory):return
                    if z3.is_store(array):addresses.append(array.arg(1));stores(array.arg(0));return
                    if z3.is_app_of(array,z3.Z3_OP_ITE):stores(array.arg(1));stores(array.arg(2));return
                    raise AssertionError('Unclassified memory constructor')
                stores(out.memory);stores(expected_memory)
                coverage=[z3.Not(z3.Or(*[address==point for point in footprint])) for address in addresses]
                values=[z3.Select(out.memory,a)!=z3.Select(expected_memory,a) for a in footprint]
                memory_violation=z3.Or(*(coverage+values))
            violation=z3.Or(register_violation(out,expected),memory_violation,
                (out.flags&bv(mask))!=(flags(out)&bv(mask) if callable(flags) else flags&bv(mask)),
                out.return_pc!=load(s.memory,s.r['esp'],4))
            suffix='-r2-bitvector-oracle' if name=='ExInterlockedAddLargeInteger-UP-normal' else '-r2-raw-return-and-stack' if name=='ExInterlockedPushEntrySList-UP-normal' else '-r2-memory-footprint' if footprint is not None else ''
            query_name=name+'-path-'+str(index)+suffix
            attempt=OUT/'proof-attempts'/(query_name+'.json')
            if attempt.exists():result=read(attempt)
            else:
                result=query(query_name,z3.And(pre,out.condition),violation)
                emit('proof-attempts/'+query_name+'.json',result)
            if not result['accepted']:
                partial=dict(name=name,entry=start,source_sha256=sha(source),
                    status='PENDING_UNKNOWN' if result['status'].startswith('PENDING') else 'COUNTEREXAMPLE',
                    closed_paths=parts,pending_or_negative_path=result,
                    all_paths_contract_closed=False,automatic_retry_prohibited_without_new_method=True,
                    independent_Unicorn_normal_oracle_pass_is_not_a_universal_proof=True)
                emit('native-contracts/'+name+'-PARTIAL.json',partial)
                proofs.append(dict(name=name,path='native-contracts/'+name+'-PARTIAL.json',paths=len(parts),status=partial['status']))
                return paths
            parts.append(result)
        code=[dict(RVA=a,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for a,i in sorted(decoded.items())]
        record=dict(name=name,entry=start,source_sha256=sha(source),instructions=code,paths=parts,
            normal_register_and_memory_relation_proved=True,endpoint_flag_mask=hex(mask),
            memory_footprint_store_coverage_used=footprint is not None,
            domain=str(pre),decoder_sha256=sha(ROOT/'symbolic_native_v55.py'),
            CPU_fault_or_debug_or_concurrency_not_inferred=True)
        emit('native-contracts/'+name+'.json',record);proofs.append(dict(name=name,path='native-contracts/'+name+'.json',paths=len(parts),status='PROVED_NORMAL'))
        return paths
    # MmSizeOfMdl never dereferences the virtual-address argument.
    s=State('MdlSize');sp=s.r['esp'];va=z3.BitVec('MdlSize_virtual_address',32);length=z3.BitVec('MdlSize_length',32)
    s.memory=store(store(s.memory,sp+bv(4),va,4),sp+bv(8),length,4)
    pre=z3.And(common(s),z3.UGT(length,bv(0)),z3.ULE(length,bv(0x7fffffff)))
    pages=z3.LShR(z3.ZeroExt(32,va&bv(4095))+z3.ZeroExt(32,length)+z3.BitVecVal(4095,64),12)
    expected=copy_expected(s);expected.update(eax=z3.Extract(31,0,pages*4+28),ecx=(length-bv(1))&bv(4095),
        edx=z3.LShR(length-bv(1),12)<<2,esp=sp+bv(12))
    temporary=(va&bv(4095))+((length-bv(1))&bv(4095));shifted=z3.LShR(temporary,12)<<2
    flags=(s.flags&bv(~0x8d5))|z3.If((temporary&bv(512))!=0,bv(1),bv(0))|z3.If(parity(shifted),bv(4),bv(0))|z3.If(shifted==0,bv(64),bv(0))
    publish('MmSizeOfMdl-normal',0x1fd52,s,pre,expected,store(s.memory,sp-bv(4),s.r['esi'],4),flags,0xfffff7ef)
    # Reject a wrong header-size interpretation, rather than comparing identical formulas.
    raw=bytearray(source.read_bytes());off=image.get_offset_from_rva(0x1fd7b);assert raw[off]==0x20;raw[off]=0x1c
    wrong=execute(pe(bytes(raw)),0x1fd52,s)[0][0]
    if not (OUT/'native-contracts/MmSizeOfMdl-negative-control.json').exists():
        negative=query('MmSizeOfMdl-wrong-header-control',pre,wrong.r['eax']!=expected['eax']);assert negative['status']=='COUNTEREXAMPLE'
        emit('native-contracts/MmSizeOfMdl-negative-control.json',negative)
    # Explicit native return masks, distinct from public Interlocked new-value returns.
    for name,start,delta in [('Exfi386InterlockedIncrementLong',0x3e38c,1),('Exfi386InterlockedDecrementLong',0x3e398,-1)]:
        s=State(name);sp=s.r['esp'];target=s.r['ecx'];old=z3.BitVec(name+'_old',32)
        s.memory=store(s.memory,target,old,4);pre=z3.And(common(s),pointer(target,4),away(s,target,4))
        new=old+bv(delta);encoded=z3.If(z3.Extract(31,31,new)==1,bv(0x8000),z3.If(new==0,bv(0x4000),bv(0)))
        expected=copy_expected(s);expected.update(eax=encoded,esp=sp+bv(4))
        flags=(s.flags&bv(~0x8d5))|bv(4)|z3.If(encoded==0,bv(64),bv(0))
        publish(name+'-normal',start,s,pre,expected,store(s.memory,target,new,4),flags,0xffffffef)
    # Native UP AddLargeInteger saves flags AFTER SUB ESP,8, not at function entry.
    s=State('AddLarge');sp=s.r['esp'];target=z3.BitVec('AddLarge_target',32);old=z3.BitVec('AddLarge_old',64);inc=z3.BitVec('AddLarge_increment',64)
    s.memory=store(s.memory,target,old,8)
    s.memory=store(store(store(s.memory,sp+bv(4),target,4),sp+bv(8),z3.Extract(31,0,inc),4),sp+bv(12),z3.Extract(63,32,inc),4)
    pre=z3.And(common(s),pointer(target,8),away(s,target,8));new=old+inc
    expected=copy_expected(s);expected.update(eax=z3.Extract(31,0,old),edx=z3.Extract(63,32,old),ecx=z3.Extract(31,0,new),esp=sp+bv(20))
    flags=(s.flags&bv(~0x8d5))|oracle_arithmetic_flags(sp-bv(4),bv(8),True)
    memory=store(s.memory,target,new,8)
    for a,v in [(sp-bv(4),s.r['ebp']),(sp-bv(8),z3.Extract(63,32,old)),(sp-bv(12),z3.Extract(31,0,old)),(sp-bv(16),flags)]:memory=store(memory,a,v,4)
    publish('ExInterlockedAddLargeInteger-UP-normal',0x3e428,s,pre,expected,memory,flags)
    # Native post-init SList routines. The counter is a raw DWORD in these bytes.
    s=State('SListPush');sp=s.r['esp'];head=s.r['ecx'];node=s.r['edx'];old=z3.BitVec('SListPush_old_next',32);count=z3.BitVec('SListPush_counter',32)
    s.memory=store(store(s.memory,head,old,4),head+bv(4),count,4)
    pre=z3.And(common(s),pointer(head,8),pointer(node,4),away(s,head,8),away(s,node,4),disjoint(head,8,node,4))
    expected=copy_expected(s);expected.update(esp=sp+bv(8))
    memory=store(store(store(store(store(s.memory,sp-bv(4),s.flags,4),sp-bv(8),old,4),node,old,4),head,node,4),head+bv(4),count+bv(1),4)
    publish('ExInterlockedPushEntrySList-UP-normal',0x3e37c,s,pre,expected,memory,s.flags)
    s=State('SListPop');sp=s.r['esp'];head=s.r['ecx'];node=z3.BitVec('SListPop_node',32);nxt=z3.BitVec('SListPop_next',32);count=z3.BitVec('SListPop_counter',32)
    s.memory=store(store(store(s.memory,node,nxt,4),head,node,4),head+bv(4),count,4)
    pre=z3.And(common(s),pointer(head,8),away(s,head,8),z3.Or(node==0,z3.And(pointer(node,4),away(s,node,4),disjoint(head,8,node,4))))
    expected=copy_expected(s);expected.update(eax=node,esp=sp+bv(4))
    base=store(s.memory,sp-bv(4),s.flags,4)
    changed=store(store(store(base,sp-bv(8),nxt,4),head,nxt,4),head+bv(4),count-bv(1),4)
    memory=z3.If(node==0,base,changed)
    publish('ExInterlockedPopEntrySList-UP-normal',0x3e368,s,pre,expected,memory,s.flags)
    # Native fallback selected by the observed boot, not the dormant CX8 body.
    s=State('Compare64');sp=s.r['esp'];target=s.r['ecx'];desired_ptr=s.r['edx'];comparand_ptr=z3.BitVec('Compare64_comparand_ptr',32)
    old=z3.BitVec('Compare64_old',64);desired=z3.BitVec('Compare64_desired',64);comparand=z3.BitVec('Compare64_comparand',64)
    s.memory=store(store(store(store(s.memory,target,old,8),desired_ptr,desired,8),comparand_ptr,comparand,8),sp+bv(4),comparand_ptr,4)
    pointers=[target,desired_ptr,comparand_ptr]
    pre=z3.And(common(s),*[pointer(a,8) for a in pointers],*[away(s,a,8) for a in pointers],
        *[disjoint(pointers[i],8,pointers[j],8) for i in range(3) for j in range(i)])
    expected=copy_expected(s);expected.update(eax=z3.Extract(31,0,old),edx=z3.Extract(63,32,old),ecx=z3.Extract(63,32,desired),esp=sp+bv(12))
    changed=store(s.memory,target,desired,8);memory=z3.If(old==comparand,changed,s.memory)
    for a,v in [(sp-bv(4),s.r['ebx']),(sp-bv(8),s.r['ebp']),(sp-bv(12),s.flags)]:memory=store(memory,a,v,4)
    footprint=[target+bv(i) for i in range(8)]+[sp-bv(i) for i in range(1,13)]
    publish('ExInterlockedCompareExchange64-UP-normal',0x3e3ec,s,pre,expected,memory,s.flags,footprint=footprint)
    counter=z3.BitVec('packed_SList_counter',32)
    negative=query('SList-UP-versus-CX8-counter-control',counter==1,(counter-bv(1))!=(counter+bv(0xffff)))
    assert negative['status']=='COUNTEREXAMPLE'
    emit('native-contracts/SList-counter-version-negative.json',negative)
    emit('native-contract-summary.json',dict(proofs=proofs,source_sha256=sha(source),
        decoder_sha256=sha(ROOT/'symbolic_native_v55.py'),normal_contracts=sum(r['status']=='PROVED_NORMAL' for r in proofs),
        pending_contracts=sum(r['status']!='PROVED_NORMAL' for r in proofs),
        actual_386_execution_and_fault_observability_still_pending=True,
        native_UP_atomicity_requires_resident_live_memory_and_no_nonmaskable_external_writers=True,
        MP_contract_not_inferred_from_UP_or_CLI=True,
        MDL_header_bytes=28,MDL_PFN_entry_bytes=4,MDL_Size_field_bytes=2,
        MmSizeOfMdl_endpoint_undefined_flags=['AF','OF'],
        AddLargeInteger_flags_saved_after_stack_allocation=True,
        Exfi386_Long_returns_raw_SF_ZF_mask_not_new_counter=True,
        SList_UP_counter_update_differs_from_dormant_CX8=True,
        SList_UP_Push_keeps_EAX_and_copies_next_via_stack=True,
        Compare64_UP_fallback_restores_entry_flags_not_CMPXCHG8B_ZF=True,
        new_replacement_admitted=False,system_integrated=False))
    print('New native contracts:',sum(r['status']=='PROVED_NORMAL' for r in proofs),'normal proved;',sum(r['status']!='PROVED_NORMAL' for r in proofs),'pending; CPU/fault/concurrency layers separate',flush=True)

if __name__=='__main__':main()
