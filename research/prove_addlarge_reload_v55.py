"""One active original NT4 fallback: remove a dataflow-redundant stack-argument reload."""
from v55_common import *
from symbolic_native_v55 import *
from prove_native_contracts_v55 import common,pointer,away,query

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());start=0x3e428;old=image.get_data(start,0x31)
    assert old[0x1c:0x1f]==bytes.fromhex('8b4508')and old[-3:]==bytes.fromhex('c21000')
    new=old[:0x1c]+old[0x1f:]
    class Candidate:
        def get_data(self,at,n):
            assert 0x2000<=at<0x2000+len(new)
            return new[at-0x2000:at-0x2000+n]
    s=State('AddLargeReload');sp=s.r['esp'];target=z3.BitVec('AddLargeReload_target',32)
    oldvalue=z3.BitVec('AddLargeReload_old',64);increment=z3.BitVec('AddLargeReload_increment',64)
    s.memory=store(s.memory,target,oldvalue,8)
    s.memory=store(store(store(s.memory,sp+bv(4),target,4),sp+bv(8),z3.Extract(31,0,increment),4),sp+bv(12),z3.Extract(63,32,increment),4)
    pre=z3.And(common(s),pointer(target,8),away(s,target,8))
    original,decoded=execute(image,start,s);candidate,newdecoded=execute(Candidate(),0x2000,s)
    assert len(original)==len(candidate)==1;a,b=original[0],candidate[0]
    violation=z3.Or(*[a.r[r]!=b.r[r]for r in REGS],a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc)
    proof=query('AddLarge-remove-redundant-reload-normal',z3.And(pre,a.condition,b.condition),violation)
    assert proof['accepted'];emit('native-contracts/AddLarge-redundant-reload-normal.json',proof)
    put(OUT/'native-components/AddLarge-original.bin',old);put(OUT/'native-components/AddLarge-without-reload.bin',new)
    emit('native-components/AddLarge-reload-opportunity.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        source_function_RVA=start,removed_RVA=0x3e444,original_bytes=old.hex(),candidate_bytes=new.hex(),
        original_size=len(old),candidate_size=len(new),code_bytes_recovered=3,
        normal_relation=proof,all_GPR_flags_return_and_stack_residual_memory_equal_in_domain=True,
        dataflow='EAX holds the Addend pointer continuously from the first argument load through the second; intervening instructions modify ECX/EDX and private lower stack slots, not EAX or its argument slot.',
        memory_events_original=len(a.events),memory_events_candidate=len(b.events),
        removed_access='One read of the already-read Addend stack argument',
        fault_debug_NMI_intervention_interior_entries_and_integration_still_open=True,
        normal_math_not_unconditional_admission=True,system_integrated=False))
    print('Active native AddLarge candidate: full normal relation proved; 49 ->46 bytes; one stack read removed; fault/debug obligations open',flush=True)

if __name__=='__main__':main()
