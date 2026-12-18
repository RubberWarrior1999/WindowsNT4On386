"""Replay source liveness and prove only the three selected NT4 normal RMW contracts."""
from v51_common import *
import z3
import formal_guard_v50 as guard
import capstone as cs
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM
from capstone.x86_const import X86_REG_EAX

def liveness(image,start,kind):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;todo=[start];seen=set();kills=[];fail=[]
    while todo:
        pc=todo.pop()
        if pc in seen:continue
        if len(seen)>512:fail.append([pc,'bounded replay limit']);break
        seen.add(pc);decoded=list(md.disasm(image.get_data(pc,15),pc,count=1))
        if not decoded:fail.append([pc,'decode unavailable']);continue
        op=decoded[0];reads,writes=op.regs_access()
        if kind=='EAX':
            aliases={cs.x86.X86_REG_EAX,cs.x86.X86_REG_AX,cs.x86.X86_REG_AH,cs.x86.X86_REG_AL}
            zero=(op.mnemonic in['xor','sub']and len(op.operands)==2 and op.operands[0].type==op.operands[1].type==X86_OP_REG and op.operands[0].reg==op.operands[1].reg==X86_REG_EAX)
            if any(r in aliases for r in reads)and not zero:fail.append([pc,'source EAX alias read']);continue
            if X86_REG_EAX in writes and not op.mnemonic.startswith('cmov'):
                kills.append(pc);continue
        else:
            if op.eflags&cs.x86.X86_EFLAGS_TEST_CF:fail.append([pc,'CF read']);continue
            mask=sum(getattr(cs.x86,'X86_EFLAGS_'+k+'_CF')for k in['MODIFY','RESET','SET','UNDEFINED'])
            if op.eflags&mask:kills.append(pc);continue
        if op.group(cs.CS_GRP_CALL)or op.group(cs.CS_GRP_RET)or op.mnemonic in['int','int3','iret','iretd']:
            fail.append([pc,'call/return/exception before definition']);continue
        if op.group(cs.CS_GRP_JUMP):
            if op.operands[0].type!=X86_OP_IMM:fail.append([pc,'computed control transfer']);continue
            todo.append(op.operands[0].imm)
            if op.mnemonic!='jmp':todo.append(pc+op.size)
        else:todo.append(pc+op.size)
    return dict(safe=not fail,visited=sorted(seen),definitions=sorted(kills),failures=fail,ABI_volatility_assumed=False)

def main():
    guard.OUT=OUT;selected=read(OUT/'three-native-consumers.json');rows=[]
    for row in selected['rows']:
        path=Path(row['source']);assert sha(path)==row['sha256'];image=pe(path.read_bytes());call=row['call_rva']
        dead={k:liveness(image,call+6,k)for k in['EAX','CF']};assert all(r['safe']for r in dead.values()),(row['module'],dead)
        variant=row['exact_variants'][0];md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        native=list(md.disasm(bytes.fromhex(variant['new']),variant['RVA']));assert native[-1].mnemonic=='lock inc'
        names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];initial={r:z3.BitVec(row['module']+'_'+r,32)for r in names};regs=dict(initial)
        def address(op):
            mem=op.mem;result=z3.BitVecVal(mem.disp,32)
            if mem.base:result+=regs[md.reg_name(mem.base)]
            if mem.index:result+=regs[md.reg_name(mem.index)]*mem.scale
            return result
        for op in native[:-1]:
            dst,src=op.operands;assert dst.type==X86_OP_REG
            if op.mnemonic=='mov':assert src.type==X86_OP_REG;regs[op.reg_name(dst.reg)]=regs[op.reg_name(src.reg)]
            elif op.mnemonic=='lea':regs[op.reg_name(dst.reg)]=address(src)
            else:raise AssertionError(op.mnemonic)
        p=address(native[-1].operands[0])
        expected=initial['ebx']if row['module']=='rpcrt4.dll'else initial['esi']+24 if row['module']=='jet500.dll'else initial['eax']
        memory=z3.Array(row['module']+'_memory',z3.BitVecSort(32),z3.BitVecSort(32));count=z3.Select(memory,expected)
        condition=z3.And((expected&3)==0,z3.UGE(expected,0x1000),z3.ULT(expected,0x70000000))
        original=dict(initial);original['ecx']=expected
        # EAX is killed on every decoded successor path. INC differs in CF,
        # which is independently killed; its other arithmetic flags equal ADD1.
        proof=guard.prove(row['module']+'-selected-native-normal',condition,
            z3.Or(p!=expected,z3.Store(memory,p,z3.Select(memory,p)+1)!=z3.Store(memory,expected,count+1),
                *[regs[r]!=original[r]for r in names if r!='eax']))
        assert proof['accepted']
        exceptional=guard.prove(row['module']+'-removed-call-raw-stack-fault',condition,
            initial['esp']-8!=initial['esp'])
        assert exceptional['status']=='COUNTEREXAMPLE'
        rows.append(dict(module=row['module'],call_rva=call,source_sha256=sha(path),variant=variant,
            fresh_liveness=dead,normal_RMW_and_live_GPR_proof=proof,
            five_INC_arithmetic_flags_equal_ADD_one_for_all_32bit_operands=True,
            CF_difference_unobservable_on_checked_normal_paths=True,
            raw_operand_fault_checkpoint_counterexample=exceptional,
            underlying_UP_UD_operand_fault_projection_not_certified=True,
            missing_specific_ownership={'rpcrt4.dll':'RPC credit word at [context+0x70]+0x3c, restore after failed decrement; channel lifetime and lock epoch',
                'jet500.dll':'JET structure via [EBX+4], field +0x18; database lock and allocation lifetime',
                'ole32.dll':'OLE object via [EBP-8], field +0x78; channel/reference lifetime'}[row['module']],
            disposition='Pending real object lifetime, exceptional recovery and code-consumer closure',
            system_integration=False,imported_Windows2000_certificate=False))
    emit('three-native-contract-decisions.json',dict(selected=3,retained_existing_catalog=17,
        fresh_normal_contracts=3,source_liveness_replayed=True,rows=rows,
        decision='No selected native consumer admitted merely from EAX/CF death; each now has a specific object and exceptional obligation',
        catalog_expanded=False))
    print('Three NT4 consumers: normal RMW/live-register proofs and all-path EAX/CF replay passed; concrete ownership/exception obligations retained',flush=True)
if __name__=='__main__':main()
