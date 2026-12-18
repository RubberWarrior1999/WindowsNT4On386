"""Bound why a common scratch-register rewrite does not improve native SListPush."""
from v55_common import *
from symbolic_native_v55 import *
from prove_native_contracts_v55 import common,pointer,away,query

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());start=0x3e37c;old=image.get_data(start,15)
    assert old[2:6]==bytes.fromhex('ff318f02')and old[-3:]==bytes.fromhex('c20400')
    model=old[:2]+bytes.fromhex('508b01890258')+old[6:]
    class Code:
        def get_data(self,pc,n):return model[pc-0x2000:pc-0x2000+n]
    s=State('SListScratchCopy');sp=s.r['esp'];head=s.r['ecx'];node=s.r['edx']
    pre=z3.And(common(s),pointer(head,8),pointer(node,4),away(s,head,8),away(s,node,4),disjoint(head,8,node,4))
    left,_=execute(image,start,s);right,_=execute(Code(),0x2000,s)
    assert len(left)==len(right)==1;a,b=left[0],right[0];domain=z3.And(pre,a.condition,b.condition)
    gpr=query('SListPush-scratch-copy-GPR-flags-data',domain,z3.Or(*[a.r[r]!=b.r[r]for r in REGS],a.flags!=b.flags,a.return_pc!=b.return_pc,
        load(a.memory,head,8)!=load(b.memory,head,8),load(a.memory,node,4)!=load(b.memory,node,4)))
    assert gpr['accepted']
    memory=query('SListPush-scratch-copy-residual-negative',domain,a.memory!=b.memory)
    assert memory['status']=='COUNTEREXAMPLE'
    emit('native-contracts/SListPush-stack-copy-alternative-rejection.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        original_sequence='PUSH dword[ECX]; POP dword[EDX]',
        hypothetical_sequence='PUSH EAX; MOV EAX,[ECX]; MOV [EDX],EAX; POP EAX',
        GPR_flags_head_and_node_relation=gpr,residual_stack_counterexample=memory,
        source_copy_bytes=4,alternative_copy_bytes=6,source_instructions=2,alternative_instructions=4,
        nominal_manual_386_clocks=dict(source=10,alternative=12),
        nominal_clocks_not_new_measurement_or_global_optimality_claim=True,
        sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/PUSH.htm',
          'https://www.scs.stanford.edu/05au-cs240c/lab/i386/POP.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/MOV.htm'],
        decision='DO_NOT_BUILD_NO_BENEFIT_AND_RESIDUAL_MEMORY_DIFFERS',
        no_integrated_or_emitted_binary_variant=True))
    print('SList scratch-copy rewrite rejected: same GPR/flags/data, different residual stack;2 extra instructions and2 bytes, no nominal cycle benefit')

if __name__=='__main__':main()
