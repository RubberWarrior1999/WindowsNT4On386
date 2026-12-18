"""Reject a tempting LEA stack reservation using the active fallback's exact flags."""
from v55_common import *
from symbolic_native_v55 import *
from prove_native_contracts_v55 import common,pointer,away,query

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());start=0x3e428;old=image.get_data(start,49)
    assert old[3:6]==bytes.fromhex('83ec08')
    model=old[:3]+bytes.fromhex('8d6424f8')+old[6:]
    class Code:
        def get_data(self,pc,n):
            assert 0x2000<=pc<0x2000+len(model)
            return model[pc-0x2000:pc-0x2000+n]
    s=State('AddLargeLEA');sp=s.r['esp'];target=z3.BitVec('AddLargeLEA_target',32)
    old64=z3.BitVec('AddLargeLEA_old',64);inc=z3.BitVec('AddLargeLEA_increment',64)
    s.memory=store(s.memory,target,old64,8)
    s.memory=store(store(store(s.memory,sp+bv(4),target,4),sp+bv(8),z3.Extract(31,0,inc),4),sp+bv(12),z3.Extract(63,32,inc),4)
    pre=z3.And(common(s),pointer(target,8),away(s,target,8))
    original,ops=execute(image,start,s);changed,newops=execute(Code(),0x2000,s)
    assert len(original)==len(changed)==1;a,b=original[0],changed[0]
    domain=z3.And(pre,a.condition,b.condition)
    registers=query('AddLarge-LEA-reservation-GPR-only',domain,z3.Or(*[a.r[r]!=b.r[r]for r in REGS],a.return_pc!=b.return_pc))
    assert registers['accepted']
    flags=query('AddLarge-LEA-reservation-live-flags-negative',domain,a.flags!=b.flags)
    assert flags['status']=='COUNTEREXAMPLE'
    stack=query('AddLarge-LEA-reservation-stack-residual-negative',domain,a.memory!=b.memory)
    assert stack['status']=='COUNTEREXAMPLE'
    emit('native-contracts/AddLarge-LEA-live-flags-rejection.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        source_RVA=start,original_instruction='SUB ESP,8',model_substitution='LEA ESP,[ESP-8]',
        GPR_and_return_only=registers,defined_flags_counterexample=flags,stack_residual_counterexample=stack,
        explanation='PUSHFD occurs after stack reservation; original SUB flags are restored on return and remain in the saved stack word. LEA keeps older flags instead.',
        no_integrated_or_emitted_binary_variant=True,decision='REJECT_NORMAL_EQUIVALENCE',
        endpoint_GPR_equality_does_not_grant_admission=True))
    print('LEA stack reservation rejected: GPRs equal but defined return flags and residual saved flags differ; SAT witnesses retained')

if __name__=='__main__':main()
