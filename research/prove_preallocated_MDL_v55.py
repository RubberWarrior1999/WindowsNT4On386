"""Compose the verified NT4 size callee with preallocated MmCreateMdl; no allocation/locking inference."""
from v55_common import *
import z3,importlib
from formal_guard_v55 import prove
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import common,pointer,away

def main():
    callee=read(OUT/'MDL/MmSizeOfMdl-full-ULONG-domain.json');assert callee['source_sha256']==sha(REF/'sources/ntoskrnl.exe')
    source=(ROOT/'symbolic_native_v55.py').read_text()
    marker="        if mnemonic=='mov':s.write(args[0],s.read(args[1],md),md)"
    assert source.count(marker)==1
    source=source.replace(marker,"        if mnemonic=='call':\n            if not CALL_SUMMARY(s,op,nxt):continue\n        elif mnemonic=='mov':s.write(args[0],s.read(args[1],md),md)")
    source=source.replace("elif mnemonic in ['and','or','xor']:","elif mnemonic in ['and','or','xor','test']:")
    source=source.replace("'xor':lambda:a^b}","'xor':lambda:a^b,'test':lambda:a&b}")
    source=source.replace("s.write(args[0],value,md)\n        elif mnemonic in ['shr'","if mnemonic!='test':s.write(args[0],value,md)\n        elif mnemonic in ['shr'")
    put(ROOT/'symbolic_calls_r2_v55.py',source.encode());e=importlib.import_module('symbolic_calls_r2_v55')
    s=e.State('PreallocatedMDL');sp=s.r['esp'];buf=z3.BitVec('PreallocatedMDL_storage',32);va=z3.BitVec('PreallocatedMDL_VA',32);n=z3.BitVec('PreallocatedMDL_Length',32)
    s.memory=Regions([('stack',sp,-32,16),('MDL',buf,0,28)])
    for address,value in[(sp+e.bv(4),buf),(sp+e.bv(8),va),(sp+e.bv(12),n)]:s.memory=region_store(s.memory,address,value,4)
    pre=z3.And(common(s),pointer(buf,4),e.disjoint(buf,28,sp-e.bv(32),48),
        z3.Or(z3.ULE(buf+e.bv(28),e.bv(0x80100000)),z3.UGE(buf,e.bv(0x80210000))))
    points=[base+e.bv(i)for name,base,lo,hi in s.memory.regions for i in range(lo,hi)]
    previous=OUT/'MDL/preallocated-region-injectivity.json'
    injective=read(previous)if previous.exists()else prove('Preallocated-MDL-region-injectivity',pre,z3.Not(z3.Distinct(*points)),timeout_ms=30000)
    assert injective['accepted'];emit('MDL/preallocated-region-injectivity.json',injective)
    for part in['entry_domain','violation']:assert sha(injective[part]['path'])==injective[part]['sha256']
    summaries=[];pruned=[]
    def call_summary(state,op,nxt):
        assert op.operands[0].type==2;target=op.operands[0].imm
        if target!=0x1fd52:
            solver=z3.Solver();solver.set(timeout=10000);solver.add(pre,state.condition)
            query=OUT/'SMT/Preallocated-MDL-unreachable-allocator.smt2';put(query,solver.to_smt2().encode());answer=str(solver.check())
            assert answer=='unsat',('Unclosed external call',hex(target),answer)
            pruned.append(dict(target=target,query_path=str(query),query_sha256=sha(query),status=answer));return False
        state.push(e.bv(0x80100000+nxt));cs=state.r['esp'];v=region_load(state.memory,cs+e.bv(4),4);length=region_load(state.memory,cs+e.bv(8),4)
        entry_flags=state.flags;temp=(v&e.bv(4095))+((length-e.bv(1))&e.bv(4095));shifted=z3.LShR(temp,12)<<2
        pages=z3.LShR(z3.ZeroExt(32,v&e.bv(4095))+z3.ZeroExt(32,length)+4095,12)
        eax=z3.If(length==0,z3.If((v&e.bv(4095))==0,e.bv(0x40001c),e.bv(0x400020)),z3.Extract(31,0,pages*4+28))
        state.memory=region_store(state.memory,cs-e.bv(4),state.r['esi'],4)
        state.r.update(eax=eax,ecx=(length-e.bv(1))&e.bv(4095),edx=z3.LShR(length-e.bv(1),12)<<2,esp=cs+e.bv(12))
        state.flags=(entry_flags&e.bv(~0x8d5))|z3.If((temp&e.bv(512))!=0,e.bv(1),e.bv(0))|z3.If(e.parity(shifted),e.bv(4),e.bv(0))|z3.If(shifted==0,e.bv(64),e.bv(0))
        state.flags=state.flags|z3.If(z3.Bool('MdlSummary_undefined_AF'),e.bv(16),e.bv(0))|z3.If(z3.Bool('MdlSummary_undefined_OF'),e.bv(0x800),e.bv(0))
        summaries.append(dict(call_RVA=op.address,callee_RVA=target,verified_full_domain_sha256=sha(OUT/'MDL/MmSizeOfMdl-full-ULONG-domain.json')))
        return True
    e.CALL_SUMMARY=call_summary;old_load,old_store=e.load,e.store
    try:
        e.load,e.store=region_load,region_store
        outputs,decoded=e.execute(pe((REF/'sources/ntoskrnl.exe').read_bytes()),0x1fd80,s)
    finally:e.load,e.store=old_load,old_store
    assert len(outputs)==1 and len(summaries)==1 and len(pruned)==1;out=outputs[0]
    off=va&e.bv(4095);pages=z3.LShR(z3.ZeroExt(32,off)+z3.ZeroExt(32,n)+4095,12)
    size=z3.Extract(15,0,pages*4+28);expected=dict(s.r);expected.update(eax=buf,ecx=off,edx=va&e.bv(0xfffff000),esp=sp+e.bv(16))
    memory=s.memory
    for address,value,width in[(buf,e.bv(0),4),(buf+e.bv(4),size,2),(buf+e.bv(6),e.bv(0),2),
        (buf+e.bv(0x10),va&e.bv(0xfffff000),4),(buf+e.bv(0x14),n,4),(buf+e.bv(0x18),off,4),
        (sp-e.bv(4),s.r['ebx'],4),(sp-e.bv(8),s.r['esi'],4),(sp-e.bv(12),s.r['edi'],4),(sp-e.bv(16),s.r['ebp'],4),
        (sp-e.bv(20),n,4),(sp-e.bv(24),va,4),(sp-e.bv(28),e.bv(0x8011fd92),4),(sp-e.bv(32),n,4)]:memory=region_store(memory,address,value,width)
    low=z3.Extract(15,0,z3.LShR(((n-e.bv(1))&e.bv(4095))+off,12));high=z3.Extract(15,0,z3.LShR(n-e.bv(1),12))
    result=low+high;wide=z3.ZeroExt(1,low)+z3.ZeroExt(1,high);signed=z3.SignExt(1,low)+z3.SignExt(1,high)
    flag_values=dict(CF=z3.UGE(wide,z3.BitVecVal(65536,17)),PF=e.parity(z3.ZeroExt(16,result)),
        AF=z3.UGE(z3.ZeroExt(1,z3.Extract(3,0,low))+z3.ZeroExt(1,z3.Extract(3,0,high)),z3.BitVecVal(16,5)),
        ZF=result==0,SF=z3.Extract(15,15,result)==1,OF=z3.Or(signed<z3.BitVecVal(-32768,17),signed>z3.BitVecVal(32767,17)))
    flags=s.flags&e.bv(~0x8d5)
    for name,value in flag_values.items():flags=flags|z3.If(value,e.bv(1<<e.BITS[name]),e.bv(0))
    violation=z3.Or(*[out.r[r]!=expected[r]for r in e.REGS],out.flags!=flags,
        out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[key]!=memory.cells[key]for key in s.memory.cells])
    proof=prove('MmCreateMdl-preallocated-full-normal-r2-VA',z3.And(pre,out.condition),violation,timeout_ms=30000)
    emit('MDL/MmCreateMdl-preallocated-full-normal-r2-VA.json',proof);assert proof['accepted']
    negative=read(OUT/'MDL/MmCreateMdl-whole-header-zero-negative.json')
    assert negative['status']=='COUNTEREXAMPLE'
    emit('MDL/MmCreateMdl-preallocated-contract-r2-VA.json',dict(status='PROVED_COMPOSED_NORMAL_PREALLOCATED_DOMAIN_VA_RETURN_SLOT',
        source_sha256=sha(REF/'sources/ntoskrnl.exe'),callee_contract_sha256=sha(OUT/'MDL/MmSizeOfMdl-full-ULONG-domain.json'),
        caller_decoder_sha256=sha(ROOT/'symbolic_calls_r2_v55.py'),region_adapter_sha256=sha(ROOT/'prove_compare64_regions_v55.py'),
        proof_driver_sha256=sha(ROOT/'prove_preallocated_MDL_v55.py'),physical_kernel_ImageBase=0x80100000,
        relative_PC_model_scope_record_sha256=sha(OUT/'MDL/preallocated-relative-PC-model-scope.json'),
        address_injectivity=injective,normal_relation=proof,callee_summaries=summaries,unreachable_allocator_proofs=pruned,
        all_Length_ULONG_values=True,all_GPR_all_defined_final_flags_return_and_memory_preserved=True,
        raw_fields_written=['Next0','SizeWORD','FlagsWORD0','StartVa','ByteCount','ByteOffset'],
        raw_bytes_8_to_15_retained_not_assumed_zero=True,whole_header_zero_negative=negative,
        storage_capacity_for_PFN_array_pinning_mapping_lifetime_fault_debug_not_certified=True,
        nonnull_preallocated_data_storage_disjoint_stack_and_kernel_code=True,
        allocation_path_not_admitted_by_this_contract=True,no_candidate_or_system_patch_integrated=True))
    print('MmCreateMdl preallocated domain composed: all GPR/flags/memory, full ULONG lengths; allocator branch proved unreachable; untouched header8bytes retained',flush=True)

if __name__=='__main__':main()
