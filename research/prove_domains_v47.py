"""Explicit normal-return composition and object-domain obligations, not an API certificate."""
from v47_common import *
import z3 as z
from prove_components_v44 import addflags,subflags
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def query(name,condition,wanted):
    s=z.Solver();s.set(timeout=15000);s.add(condition);r=s.check();assert str(r)==wanted
    payload=s.to_smt2().encode();digest=hashlib.sha256(payload).hexdigest()
    path=OUT/'SMT-contracts'/str(name+'-'+digest[:16]+'.smt2');put(path,payload)
    return dict(result=str(r),path=str(path),sha256=sha(path),counterexample=str(s.model())if r==z.sat else None)

def main():
    x,current,delta=z.BitVecs('expected current delta',32);rows=[]
    for name,d in [('Increment',z.BitVecVal(1,32)),('Decrement',z.BitVecVal(-1,32)),('ExchangeAdd',delta)]:
        desired=x+d;reconstructed=desired-d
        restore=query(name+'-expected-reconstruction',reconstructed!=x,'unsat')
        branch=query(name+'-CAS-retry-condition',(current==reconstructed)!=(current==x),'unsat')
        normal=addflags(x,d)
        if name=='Decrement':
            sub=subflags(x,z.BitVecVal(1,32));old=[addflags(x,z.BitVecVal(-1,32))[0]]+sub[1:]
            new=[z.Not(sub[0])]+sub[1:]
        else:old=new=normal
        flag=query(name+'-six-flags',z.Or(*[a!=b for a,b in zip(old,new)]),'unsat')
        rows.append(dict(operation=name,reconstruction=restore,retry=branch,flags=flag,
            depends_on_CAS_EAX_old_ECX_operand_EDX_desired=True,all_fault_and_debug_contexts_proved=False))
    p,e,lo,hi=z.BitVecs('operand entry_sp object_low object_high',32)
    # Unsigned no-wrap intervals: outgoing argument slots are not caller locals.
    valid=z.And(z.ULT(lo,hi),z.UGE(p,lo),z.ULE(p,0xfffffffc),z.ULT(p+3,hi),z.UGE(lo,e+16),z.ULE(e,0xfffffff0),z.UGE(e,0x10000))
    overlap=z.And(z.ULE(p,e-1),z.UGE(p+3,e-56))
    wrap_counterexample=query('unexcluded-upper-bound-wrap-counterexample',z.And(valid,overlap),'sat')
    valid=z.And(valid,z.ULE(e,0xffffffef))
    local=query('valid-caller-local-disjoint-success-stack',z.And(valid,overlap),'unsat')
    bottom=z.BitVec('callee_stack_bottom',32)
    any_depth=query('valid-caller-local-disjoint-any-downward-stack',z.And(valid,z.ULE(bottom,e),z.ULE(p,e-1),z.UGE(p+3,bottom)),'unsat')
    old_alias=read(V45/'Interlocked-stack-alias-counterexample.json');assert sha(old_alias['query_path'])==old_alias['query_sha256']
    s=z.Solver();s.from_string(Path(old_alias['query_path']).read_text());assert s.check()==z.sat
    i,j=z.BitVecs('history_i history_j',32)
    unique=query('increment-return-uniqueness-1024',z.And(z.ULT(i,1024),z.ULT(j,1024),i!=j,x+i+1==x+j+1),'unsat')
    k=pe((REF/'sources/kernel32.dll').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    success=[dict(rva=t.address,bytes=t.bytes.hex(),asm=t.mnemonic+' '+t.op_str)for t in md.disasm(k.get_data(0x5c13f,24),0x5c13f)]
    assert any(t['asm']=='mov ecx, dword ptr [ebp + 0xc]'for t in success)
    assert any(t['asm']=='mov edx, dword ptr [ebp + 0x10]'for t in success)
    emit('Interlocked-composition-contract-r2.json',dict(operations=rows,valid_caller_local_separation=local,valid_caller_local_any_downward_depth=any_depth,
        modeled_steady_state_success_stack_interval_bytes=56,exact_CAS_initializer_and_failure_stack_depth_not_certified=True,cached_386_CAS_route_required_for_steady_state_cost=True,
        range_model_wrap_counterexample_retained=wrap_counterexample,failure_dispatch_stack_depth_not_closed=True,
        prior_nine_runtime_counterexamples_preserved=True,prior_symbolic_counterexample_still_sat=True,
        unique_increment_returns_conditional_on_linearizable_CAS=unique,CAS_source_image_sha256=sha(REF/'sources/kernel32.dll'),CAS_success_return_instructions=success,
        object_conditions=['aligned complete DWORD within live allocation','ordinary RAM, not devices or write-watch protocol',
            'RW private/resolved pages for the admitted success domain','no concurrent free, unmap or protection change',
            'operand physically disjoint from helper/CAS stack, argument slots and control data','one processor; no NMI/DMA writers','COW and faults require separately checked recovery contract'],
        certified_global_export_replacement=False,new_kernel_RAS_implementation=False,CMPXCHG8B_handler_changed=False))
    print('Normal-return composition and caller-local separation proved; exception/debug obligations remain explicit',flush=True)

if __name__=='__main__':main()
